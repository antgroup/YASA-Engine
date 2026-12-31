# Static AST termination fixture: circular imports verify collector loop bounds.
from mod_a import AClass


class BClass(AClass):
    pass
