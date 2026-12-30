import streamlit as st
import streamlit.components.v1 as components

bio = st.text_input("Bio")
st.markdown(bio, unsafe_allow_html=True)
st.html(bio)
components.html(bio)
