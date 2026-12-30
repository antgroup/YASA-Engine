import os
import streamlit as st

st.text_input("Command", key="cb_cmd")

def run_saved_cmd():
    cmd = st.session_state["cb_cmd"]
    os.system(cmd)

st.button("Execute", on_click=run_saved_cmd)
