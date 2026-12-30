from ninja import NinjaAPI as API

api = API()


@api.get('/hello')
def hello(request, name: str = 'reader'):
    return {'message': name}


@api.post('/greeting')
async def greeting(request, language: str):
    return {'language': language}
