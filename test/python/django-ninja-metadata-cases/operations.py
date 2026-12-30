from ninja import NinjaAPI

api = NinjaAPI()


@api.api_operation(['HEAD', 'OPTIONS'], '/status')
def status(request):
    return {'status': 'ready'}


@api.api_operation(methods=['GET', 'POST'], path='/greeting')
def keyword_operation(request):
    return {'message': 'hello'}


METHODS = ['PUT']


@api.api_operation(METHODS, '/dynamic')
def dynamic_operation(request):
    return {'message': 'ready'}
