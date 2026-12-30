from ninja import NinjaAPI, Schema


class Greeting(Schema):
    label: str


api = NinjaAPI()
DEFAULT_STYLE = 'fixture_style_marker'


def default_label():
    return 'fixture_label_marker'


@api.post('/typed')
async def typed(
    request, greeting: Greeting, *, count: int = 1,
    label: str = default_label(), style: str = DEFAULT_STYLE,
):
    return {'label': greeting.label, 'count': count, 'style': style}
