from pyramid.config import Configurator

config = Configurator()
config.add_route("cross_cfg", "/cross_cfg")
