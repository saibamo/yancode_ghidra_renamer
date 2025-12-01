from typing import Any, List, Optional, Set, Tuple, Union

import hashlib
from ghidra.program.model.listing import Function, Program, Listing, FunctionManager
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor
from ghidra.program.model.lang import OperandType

class YanHelper:
    """
    Shared helper utilities for traversing Yan85 interpreter call graphs.
    """

    def __init__(self, program: Program, function_manager: FunctionManager, listing: Listing) -> None:
        """
        Store the program handles required for call-graph analysis.
        :param program: The Ghidra Program instance being analyzed.
        :type program: Program
        :param function_manager: The program's FunctionManager.
        :type function_manager: FunctionManager
        :param listing: The program's Listing.
        :type listing: Listing
        """
        self.program = program
        self.function_manager = function_manager
        self.listing = listing

    def get_direct_callees_of(
        self, func: Function, return_count: bool = False
    ) -> Union[List[Function], Tuple[List[Function], int]]:
        """
        Return direct callees of *func* and optionally the total call count.
        :param func: The function whose direct callees are to be found.
        :type func: Function
        :param return_count: Whether to return the total call count alongside the callees.
        :type return_count: bool
        :return: A list of direct callee functions, and optionally the total call count.
        :rtype: List[Function]
        """
        
        callees: Set[Function] = set()
        count = 0
        body = func.getBody()
        instr_it = self.listing.getInstructions(body, True)

        while instr_it.hasNext():
            inst = instr_it.next()
            flow = inst.getFlowType()
            if not flow.isCall():
                continue

            refs = inst.getReferencesFrom()
            for ref in refs:
                if not ref.getReferenceType().isCall():
                    continue
                count += 1
                to_addr = ref.getToAddress()
                callee = self.function_manager.getFunctionAt(to_addr)
                if callee is not None and not callee.isThunk():
                    callees.add(callee)

        if return_count:
            return list(callees), count
        return list(callees)
    

    def extract_function_features_for_hashing(self, func: Function) -> List[str]:
        """
        Extracts the features (aka the Assembly mnemonics) of the given function and returns them as a list of strings.
        :param func: The function whose features are to be extracted.
        :type func: Function
        :return: A list of mnemonics representing the function's features.
        :rtype: List[str]
        """

        features = []

        inst_iterator = self.listing.getInstructions(func.getBody(), True)

        while inst_iterator.hasNext():
            instruction = inst_iterator.next()
            mnemonic = instruction.getMnemonicString()
            flow_type = instruction.getFlowType()

            if flow_type.isCall():
                mnemonic = "CALL"
                callee = self._resolve_call_to_function(instruction)
                if callee is None:
                    features.append(mnemonic + " UNKNOWN")
                elif callee.isThunk() or callee.isExternal():
                    canonical_name = self._canonical_external_name(callee)
                    features.append(mnemonic + " EXT_" + canonical_name)
                else:
                    features.append(mnemonic + " INT")
                continue

            instruction_operands = []
            i = 0
            while i < instruction.getNumOperands():
                operand_type = instruction.getOperandType(i)
                match operand_type:
                    case OperandType.REGISTER:
                        instruction_operands.append("R")
                    case OperandType.SCALAR:
                        if mnemonic.startswith("CMP"):
                            instruction_operands.append("I")
                            i += 1
                            continue
                        scalar_value = instruction.getScalar(i).getValue()
                        if scalar_value is None:
                            instruction_operands.append("I_None")
                        elif scalar_value <= 255:
                            instruction_operands.append(f"I{scalar_value}")
                        else:
                            instruction_operands.append("I_BIG")
                    case OperandType.ADDRESS:
                        instruction_operands.append("A")
                    case _:
                        instruction_operands.append("O") # Other/Unknown

                i += 1
            features.append(mnemonic + " " + ", ".join(instruction_operands))

        return features
    

    def hash_function(self, func: Function, mode:str="sha256") -> str:
        """
        Hash the given function's bytes using the specified hashing algorithm.
        :param func: The function to be hashed.
        :type func: Function
        :param mode: The hashing algorithm to use (default is "sha256"), other valid inputs are "md5" or "sha1".
        :type mode: str
        :return: The hexadecimal hash string of the function's bytes.
        :rtype: str
        """

        function_features = self.extract_function_features_for_hashing(func)
        function_byte_representation = "|".join(function_features).encode('utf-8')

        if mode == "md5":
            hasher = hashlib.md5()
        elif mode == "sha1":
            hasher = hashlib.sha1()
        elif mode == "sha256":
            hasher = hashlib.sha256()
        else:
            raise ValueError(f"Unsupported hash mode: {mode}")

        hasher.update(function_byte_representation)
        return hasher.hexdigest()
    

    def decompile_function(self, func: Function, timeout:int=60) -> List[str]:
        """
        This method will return a line by line list of decompiled C code for the given function.
        :param func: The function to be decompiled.
        :type func: Function
        :param timeout: The maximum time in seconds to wait for the decompilation.
        :type timeout: int
        :return: A list of strings representing the decompiled C code lines.
        :rtype: List[str]
        """

        decompiler_interface = DecompInterface()
        decompiler_interface.openProgram(self.program)

        monitor = ConsoleTaskMonitor()

        decompilation_result = decompiler_interface.decompileFunction(func, timeout, monitor)

        if not decompilation_result or not decompilation_result.getDecompiledFunction():
            raise RuntimeError(f"Decompilation failed for function {func.getName()}")
        
        decompiled_c_code = decompilation_result.getDecompiledFunction().getC()

        return decompiled_c_code.splitlines()
    
    def _resolve_call_to_function(self, call_instruction) -> Optional[Function]:
        """
        Resolve the callee function from a call instruction.
        :param call_instruction: The call instruction to resolve.
        :type call_instruction: Instruction
        :return: The resolved callee function, or None if not found.
        :rtype: Function
        """

        refs = call_instruction.getReferencesFrom()
        for ref in refs:
            if ref.getReferenceType().isCall():
                to_addr = ref.getToAddress()
                callee = self.function_manager.getFunctionAt(to_addr)
                if callee is not None:
                    return callee
        return None
    
    def _canonical_external_name(self, func):
        """
        Canonicalize external function names a bit:
        strip version / PLT suffixes like 'read@plt' or 'read@@GLIBC_2.2.5'.
        Adjust to taste.
        """
        name = func.getName()
        
        at = name.find('@')
        if at != -1:
            name = name[:at]
        return name
    
    def _compute_callee_fingerprint(self, func: Function) -> str:
        """
        Compute a callee-based fingerprint for the given function.
        :param func: The function for which to compute the fingerprint.
        :type func: Function
        :return: The callee-based fingerprint string.
        :rtype: str
        """

        callees = self.get_direct_callees_of(func)
        call_fingerprint_dict = {}
        for callee in callees:
            name = callee.getName()
            if name in ["read_memory", "sys_open", "read_register", "write_memory", "sys_write", "write_register", "sys_read", "sys_exit", "sys_sleep"]:
                call_fingerprint_dict[name] = call_fingerprint_dict.get(name, 0) + 1

        return",".join(f"{k}:{v}" for k, v in sorted(call_fingerprint_dict.items()))