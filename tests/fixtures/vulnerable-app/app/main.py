import subprocess
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import openai
app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True)
client = openai.OpenAI()
@app.post("/run")
def run(q: str):
    out = client.chat.completions.create(model="gpt-4o", messages=[{"role":"user","content":q}])
    code = out.choices[0].message.content
    exec(code)
    subprocess.run(code, shell=True)
    return {"ok": True}
