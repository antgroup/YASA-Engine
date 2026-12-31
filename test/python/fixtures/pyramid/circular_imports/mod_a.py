# Static AST boundary fixture: circular module imports must terminate cleanly.
from .mod_b import config_b

config_a = config_b
