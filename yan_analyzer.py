#Yanalyzing
#Recover YAN85 "assembly" from calls to VM instruction functions in the
#decompiled C of the current function (e.g. execute_program).
#@author Saibamo
#@category Assembly
#@keybinding 0
#@menupath 
#@toolbar 
#@runtime PyGhidra

from typing import Optional
import os
from ghidra.program.model.listing import Program

from identifiers.main_identifier import MainIdentifier
from identifiers.run_program_identifier import RunProgramIdentifier
from identifiers.yan_instruction_identifier import YanInstructionIdentifier
from identifiers.second_level_function_identifier import SecondLevelFunctionIdentifier


class YanAnalyzer:
    """
    This class is built to analyze the Yan85 Assembly dialect.
    """

    def __init__(self) -> None:
        """
        Prepare the analyzer for execution inside PyGhidra.
        """

    def run(self) -> None:
        """
        Execute the end-to-end Yan85 reconstruction workflow.
        """
        
        program: Optional[Program] = getCurrentProgram()
        if program is None:
            raise RuntimeError("getCurrentProgram() returned None; run inside PyGhidra.")

        main_identifier = MainIdentifier(program)
        main_function = main_identifier.id()

        print(f"Identified main function: {main_function.getName()} at {main_function.getEntryPoint()}")

        run_program_identifier = RunProgramIdentifier(program, main_function)
        run_program_function = run_program_identifier.id()

        print(f"Identified run_program function: {run_program_function.getName()} at {run_program_function.getEntryPoint()}")

        second_level_identifier = SecondLevelFunctionIdentifier(program, run_program_function)
        second_level_identifier.id()

        yan_instruction_identifier = YanInstructionIdentifier(program, run_program_function)
        yan_instruction_identifier.id()

def main() -> None:
    """
    Entry point invoked by PyGhidra's Python runtime.
    """
    
    analyzer = YanAnalyzer()
    print("Running Yan85 Analyzer... V0.1")
    analyzer.run()


if __name__ == "__main__":
    main()
