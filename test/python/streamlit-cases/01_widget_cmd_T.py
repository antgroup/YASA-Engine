import os
import streamlit as st

name = st.text_input("Host")
os.system("ping -c 1 " + name)

prompt = st.chat_input("Ask")
os.system(prompt)
