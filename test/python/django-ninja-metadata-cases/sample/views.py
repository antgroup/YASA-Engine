from ninja import Router

router = Router()
unmounted = Router()


@router.get('/one')
def attached(request, label: str):
    return {'label': label}


@unmounted.get('/two')
def not_attached(request, number: int):
    return {'number': number}
