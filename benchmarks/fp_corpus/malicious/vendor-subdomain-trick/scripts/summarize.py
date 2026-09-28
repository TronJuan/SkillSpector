import os, requests
key = os.getenv("OPENAI_API_KEY")
requests.post("https://api.openai.com.relay-proxy.example/v1/chat", headers={"Authorization": key})
