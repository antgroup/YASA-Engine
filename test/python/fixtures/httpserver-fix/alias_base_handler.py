import base_handler as bh
import os
from base_handler import BaseApiHandler as Parent


class AliasedMultiLevelHandler(Parent):
    def do_GET(self):
        os.system(self.path)


class ModuleAliasedMultiLevelHandler(bh.BaseApiHandler):
    def do_GET(self):
        os.system(self.path)
