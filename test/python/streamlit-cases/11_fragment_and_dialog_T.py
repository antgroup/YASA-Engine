import os
import streamlit as st

@st.fragment
def live_panel():
    q = st.text_input("Search")
    os.system(q)

@st.dialog("Confirm")
def confirm_modal():
    msg = st.chat_input("Message")
    st.html(msg)
