from typing import List, Set
import json

from ghidra.program.model.listing import Program, Function
from ghidra.program.model.symbol import SourceType

from identifiers.identifier import Identifier

class YanInstructionIdentifier(Identifier):
    """
    This class is responsible for identifying YAN85 assembly instructions (like interpret_add, interpret_imm, etc.)
    from the decompiled C code.
    """

    def __init__(self, program: Program, run_program_function: Function) -> None:
        """
        YanInstructionIdentifier constructor.
        :param program: The Ghidra Program instance being analyzed.
        :type program: Program
        :param run_program_function: The previously identified run_program function.
        :type run_program_function: Function
        """
        super().__init__(program)
        self.run_program_function = run_program_function
        try:
            with open("ghidra_outputs/yan_callee_fingerprint_table.json", "r") as f:
                self.fingerprint_table = json.load(f)
        except FileNotFoundError:
            self.fingerprint_table = {}

    def id(self, create_mode: bool = False) :
        """
        Return second-level helper functions reachable from instruction handlers.
        :param create_mode: Whether to create the callee-based fingerprint table instead of identifying functions, default False.
        :type create_mode: bool
        """
        
        instruction_functions = self.helper.get_direct_callees_of(self.run_program_function)

        if create_mode:
            self._create_callee_fingerprint_table(instruction_functions)
            return

        for func in instruction_functions:
            fingerprint = self.helper._compute_callee_fingerprint(func)
            if fingerprint in self.fingerprint_table:
                func_name = self.fingerprint_table[fingerprint]
                func.setName(func_name, SourceType.USER_DEFINED)
        

    
    

    def _create_callee_fingerprint_table(self, instruction_functions:List[Function]) -> None:
        """
        Create a callee-based fingerprint table for instruction functions.
        :param instruction_functions: The List of identified instruction functions.
        :type instruction_functions: List[Function]
        """

        fingerprint_table = {}

        for func in instruction_functions:
            fingerprint_table[self.helper._compute_callee_fingerprint(func)] = func.getName()

        with open("ghidra_outputs/yan_callee_fingerprint_table.json", "w") as f:
            json.dump(fingerprint_table, f, indent=4)