import httpx
import aiohttp
from fastapi import FastAPI

app = FastAPI()


async def fetch_via_httpx(target_url: str):
    async with httpx.AsyncClient() as ac:
        return await ac.get(target_url)


@app.get('/httpx')
def handle_httpx(endpoint: str):
    httpx.get(endpoint)
    httpx.request('POST', endpoint)
    with httpx.Client() as client:
        client.delete(url=endpoint)
    return {'ok': True}


@app.get('/async-clients')
async def handle_async_clients(url: str):
    await fetch_via_httpx(url)
    async with aiohttp.ClientSession() as session:
        async with session.get(url) as resp:
            _ = resp
        async with session.request('GET', url=url) as resp2:
            _ = resp2
    return {'ok': True}
