import os
import streamlit as st

st.session_state["internal_mode"] = "safe_default"
os.system(st.session_state["internal_mode"])
os.system(st.session_state.get("internal_mode"))
