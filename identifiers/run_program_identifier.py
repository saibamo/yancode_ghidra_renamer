from typing import Any, List, Tuple

from ghidra.program.model.symbol import SourceType
from ghidra.program.model.listing import Program, Function

from identifiers.identifier import Identifier

class RunProgramIdentifier(Identifier):
    """
    Identify the Yan85 interpreter's run_program routine.
    """

    def __init__(self, program: Program, main: Function) -> None:
        """
        RunProgramIdentifier constructor.
        :param program: The Ghidra Program instance being analyzed.
        :type program: Program
        :param main: The previously identified main function.
        :type main: Function
        """

        super().__init__(program)
        self.main_func = main

    def id(self) -> Function:
        """
        Return the function that orchestrates Yan85 bytecode execution.
        :return: The identified run_program function.
        :rtype: Function
        """

        main_callees = self.helper.get_direct_callees_of(self.main_func)
        ranked = self._rank_main_callees(main_callees)
        if not ranked:
            raise RuntimeError("No callees found in main function.")
        run_program_func = ranked[0][0]
        
        if ranked[0][1][0] < 2:
            # we need to go deeper
            temp_main = self.main_func
            run_program_func.setName("outer_run_program", SourceType.USER_DEFINED)
            self.main_func = ranked[0][0]
            run_program_func = self.id()
            self.main_func = temp_main

        run_program_func.setName("run_program", SourceType.USER_DEFINED)
        return run_program_func

    def _rank_main_callees(self, callees: List[Function]) -> List[Tuple[Function, Tuple[int, int]]]:
        """
        Score main's callees by call volume plus distinct sub-callees.
        :param callees: The list of functions called by main.
        :type callees: List[Function]
        :return: A sorted list of functions with their (total_calls, distinct_callees) scores.
        :rtype: List[Tuple[Function, Tuple[int, int]]]
        """

        ranked = {}

        for func in callees:
            distinct_callees, total_calls = self.helper.get_direct_callees_of(func, True)
            distinct_count = len(distinct_callees)
            score = (total_calls, distinct_count)
            ranked[func] = score

        return sorted(ranked.items(), key=lambda item: item[1], reverse=True)