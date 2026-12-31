def render_options():
    text = "\n".join(
        f'<option value="{value}">{label}</option>'
        for value, label in [("number", "number"), ("secret", "secret")]
    )
    with open(text, "r") as stream:
        return stream.read()
