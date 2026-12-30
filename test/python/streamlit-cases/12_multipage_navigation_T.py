import os
import streamlit as st

def admin_page():
    cmd = st.text_input("Admin Command")
    os.system(cmd)

pg = st.Page(admin_page)
st.navigation([pg])
