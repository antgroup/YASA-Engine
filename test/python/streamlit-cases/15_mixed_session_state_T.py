import os
import streamlit as st

st.text_input("Command", key="mixed_cmd")
st.session_state["safe_cfg"] = "readonly"

os.system(st.session_state["mixed_cmd"])
os.system(st.session_state["safe_cfg"])
os.system(st.session_state.get("safe_cfg"))
os.system(st.session_state.get("mixed_cmd"))
