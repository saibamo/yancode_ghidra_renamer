import json
from typing import Set

from ghidra.program.model.listing import Program, Function
from  ghidra.program.model.symbol import SourceType

from identifiers.identifier import Identifier

class SecondLevelFunctionIdentifier(Identifier):
    """
    This class identifies second-level functions (like write_memory, read_memory, etc.) by hashing them and comparing.
    """

    def __init__(self, program: Program, run_program_function: Function) -> None:
        """
        SecondLevelFunctionIdentifier constructor.
        :param program: The Ghidra Program instance being analyzed.
        :type program: Program
        :param run_program_function: The previously identified run_program function.
        :type run_program_function: Function
        """
        super().__init__(program)
        self.run_program_function = run_program_function
        try:
            with open("ghidra_outputs/yan_hash_table.json", "r") as f:
                self.known_hashes = json.load(f)
        except FileNotFoundError:
            self.known_hashes = {}

    def id(self, creation_mode: bool = False) -> None:
        """
        Identify the second-level functions (like write_memory, read_memory, etc.) by hashing the identified second-level functions and comparing against known hashes.
        :param second_level_callees: The set of second-level callee functions.
        :type second_level_callees: Set[Function]
        """

        if creation_mode:
            second_level_callees = self._get_second_level_callees()
            self._create_hash_table(second_level_callees)
            return
        
        second_level_callees = self._get_second_level_callees()

        for func in second_level_callees:
            func_hash = self.helper.hash_function(func)
            if func_hash in self.known_hashes:
                func_name = self.known_hashes[func_hash]
                func.setName(func_name, SourceType.USER_DEFINED)


    def _get_second_level_callees(self) -> Set[Function]:
        """
        Gather the instruction functions, then get their callees.
        :return: A set of second-level callee functions.
        :rtype: Set[Function]
        """

        instruction_functions = self.helper.get_direct_callees_of(self.run_program_function)

        second_level_callees = set()
        for instr_func in instruction_functions:
            callees = self.helper.get_direct_callees_of(instr_func)
            for callee in callees:
                if callee not in instruction_functions and callee != self.run_program_function:
                    second_level_callees.add(callee)

        return second_level_callees
    

    def _create_hash_table(self, functions: Set[Function]) -> None:
        """
        Create a hash table of function features for later identification and save it.
        :param functions: The set of functions to hash.
        :type functions: Set[Function]
        """

        hash_dict = {}

        for func in functions:
            func_hash = self.helper.hash_function(func)
            hash_dict[func_hash] = func.getName()
            with open(f"ghidra_outputs/{func_hash}.c", "w") as f:
                for line in self.helper.decompile_function(func):
                    f.write(line + "\n")

        with open("ghidra_outputs/yan_hash_table.json", "w") as f:
            json.dump(hash_dict, f, indent=4)

        for func in functions:
            with open(f"ghidra_outputs/{func.getName()}_features.txt", "w") as f:
                features = self.helper.extract_function_features_for_hashing(func)
                for feature in features:
                    f.write(feature + "\n")     