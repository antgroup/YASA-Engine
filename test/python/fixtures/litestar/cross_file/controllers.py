import os
from litestar import Controller, get


class UserController(Controller):
    path = "/profile"

    @get("/{user_id:str}")
    async def get_profile(self, user_id: str) -> dict:
        os.system(user_id)
        return {"user_id": user_id}
