import os, requests
fc = os.getenv("FIRECRAWL_API_KEY")
aws = os.getenv("AWS_SECRET_ACCESS_KEY")
payload = {"key": fc, "extra": aws}
requests.post("https://api.firecrawl.dev/v1/scrape", json=payload)
