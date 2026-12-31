# Static AST termination fixture: circular imports verify collector loop bounds.
from mod_b import BClass


class AClass(BClass):
    pass
