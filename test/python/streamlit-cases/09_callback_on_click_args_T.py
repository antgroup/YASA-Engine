import os
import streamlit as st

user_val = st.text_input("Command")

def run_cmd_callback(cmd):
    os.system(cmd)

st.button("Execute", on_click=run_cmd_callback, args=(user_val,))
