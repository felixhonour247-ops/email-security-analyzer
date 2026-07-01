import requests

API_KEY = "f7cae0504d3533f42c7114a166bc2430a7fb79da6b3cc41661df712e9f698bfb"

file_hash = "44d88612fea8a8f36de82e1278abb02f"

url = f"https://www.virustotal.com/api/v3/files/{file_hash}"

headers = {
    "x-apikey": API_KEY
}

response = requests.get(url, headers=headers)

print(response.json())