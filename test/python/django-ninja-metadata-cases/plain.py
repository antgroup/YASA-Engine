def decorate(function):
    return function


@decorate
def greeting_without_framework(name: str):
    return {'message': name}
