from typing import Optional

from identifiers.identifier import Identifier


from ghidra.program.model.scalar import Scalar
from ghidra.program.model.listing import Program, Function
from ghidra.program.model.symbol import SourceType, SymbolType
from ghidra.program.model.address import Address

class MainIdentifier(Identifier):
    """
    Identify the program's true main routine within PyGhidra.
    """

    def __init__(self, program: Program) -> None:
        super().__init__(program)

    def id(self) -> Function:
        """
        Locate and rename the main function if it lacks a symbol.
        :return: The identified main function.
        :rtype: Function
        """

        entry_func = self._find_entry_point()
        main_func = self._find_main_from_entry(entry_func)
        if main_func is None:
            raise RuntimeError("Failed to identify main function.")
        self._rename_to_main(main_func)
        return main_func

    def _find_entry_point(self) -> Function:
        """
        Locate the entry point function using the program's symbol table.
        :return: The entry point function.
        :rtype: Function
        """
        symtab = self.program.getSymbolTable()
        fm = self.function_manager

        candidates = []
        ep_iter = symtab.getExternalEntryPointIterator()
        for addr in ep_iter:
            sym = symtab.getPrimarySymbol(addr)
            if sym is None or sym.getSymbolType() != SymbolType.FUNCTION:
                continue
            candidates.append((addr, sym.getName()))

        if not candidates:
            raise RuntimeError("No function-type external entry points found in the program.")

        preferred_addr = None
        for addr, name in candidates:
            if name in ("entry", "_start", "start"):
                preferred_addr = addr
                break

        if preferred_addr is None:
            preferred_addr, _ = min(candidates, key=lambda x: x[0])

        entry_func = fm.getFunctionAt(preferred_addr)
        if entry_func is None:
            raise RuntimeError("No function found at the chosen entry point address {}.".format(preferred_addr))
        return entry_func

    def _find_main_from_entry(self, entry_func: Function) -> Optional[Function]:
        """
        Walk backward from __libc_start_main to find the true main.
        :param entry_func: The program's entry point function.
        :type entry_func: Function
        :return: The identified main function, or None if not found.
        :rtype: Optional[Function]
        """
        listing = self.program.getListing()
        instr_iter = listing.getInstructions(entry_func.getBody(), True)

        for ins in instr_iter:
            ft = ins.getFlowType()
            if not ft.isCall():
                continue

            flows = ins.getFlows()
            if not flows:
                continue
            callee = self.function_manager.getFunctionAt(flows[0])
            if callee is None:
                continue

            name = callee.getName()
            if "__libc_start_main" not in name:
                continue

            prev = ins
            for _ in range(15):
                prev = prev.getPrevious()
                if prev is None or prev.getNumOperands() < 2:
                    continue

                dst = prev.getOpObjects(0)
                src = prev.getOpObjects(1)
                if len(dst) != 1 or len(src) != 1:
                    continue
                if str(dst[0]) != "RDI":
                    continue
                if not isinstance(src[0], Scalar):
                    continue

                main_addr = self._scalar_to_addr(src[0])
                main_func = self.function_manager.getFunctionAt(main_addr)
                if main_func is None:
                    main_func = self.function_manager.createFunction("main", main_addr)
                return main_func
        return None

    def _scalar_to_addr(self, scalar: Scalar) -> Address:
        """
        Convert a Scalar immediate into a program address.
        :param scalar: The Scalar immediate value.
        :type scalar: Scalar
        :return: The corresponding program address.
        :rtype: Address
        """
        
        af = self.program.getAddressFactory()
        space = af.getDefaultAddressSpace()
        return space.getAddress(scalar.getUnsignedValue())

    def _rename_to_main(self, func: Function) -> None:
        """
        Rename the discovered function to 'main' for clarity.
        """
     
        func.setName("main", SourceType.USER_DEFINED)