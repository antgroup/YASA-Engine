from blacksheep import Application
from handlers import cross_show
from routes import router

app = Application(router=router)
app.router.add_get("/cross/{cid}", cross_show)
