import os
import streamlit as st

st.text_input("Command", key="user_cmd")

v1 = st.session_state["user_cmd"]
os.system(v1)

v2 = st.session_state.user_cmd
os.system(v2)

v3 = st.session_state.get("user_cmd")
os.system(v3)
