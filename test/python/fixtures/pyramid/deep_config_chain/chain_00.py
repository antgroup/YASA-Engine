from pyramid.config import Configurator

config = Configurator()
config.add_route("deep_chain", "/deep_chain")
