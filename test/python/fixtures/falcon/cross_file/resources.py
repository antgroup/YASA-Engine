import os


class UserResource:
    def on_get(self, req, resp, user_id):
        os.system(user_id)
