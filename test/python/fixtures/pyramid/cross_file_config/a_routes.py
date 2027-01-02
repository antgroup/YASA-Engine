from .b_config import config
from .c_views import cross_cfg_view

config.add_view(cross_cfg_view, route_name="cross_cfg", renderer="json")
