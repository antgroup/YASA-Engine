from .chain_10 import config
from .views import deep_chain_view

config.add_view(deep_chain_view, route_name="deep_chain", renderer="json")
