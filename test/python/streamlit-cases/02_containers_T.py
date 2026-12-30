import os
import streamlit as st

bio = st.sidebar.text_area("Sidebar Note")
os.system(bio)

col1, col2 = st.columns(2)
q = col1.text_input("Column Query")
os.system(q)

tab1, tab2 = st.tabs(["Upload", "Settings"])
up = tab1.file_uploader("Upload file")
os.system(up)
