import os

class FakeUI:
    session_state = {"k": "safe"}
    def text_input(self, label, key=None):
        return "safe_constant"
    def markdown(self, body, unsafe_allow_html=False):
        return body

ui = FakeUI()
v = ui.text_input("x", key="k")
ui.markdown(v, unsafe_allow_html=True)
os.system(ui.session_state["k"])
