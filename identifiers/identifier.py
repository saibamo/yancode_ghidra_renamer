from ghidra.program.model.listing import FunctionManager, Listing, Program

from identifiers.yan_helper import YanHelper

class Identifier:
    """
    Base class providing shared Program utilities for specialized identifiers.
    """

    def __init__(self, program: Program) -> None:
        """
        Capture core Ghidra handles used by subclasses.
        :param program: The Ghidra Program instance being analyzed.
        :type program: Program
        """

        self.program = program
        self.function_manager = program.getFunctionManager()
        self.listing = program.getListing()
        self.helper = YanHelper(program, self.function_manager, self.listing)
        