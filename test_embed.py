import requests

url = "https://api.granite.ibm.com/vectors"  # replace with correct endpoint
headers = {
    "Authorization": "Bearer YOUR_API_KEY",
    "Content-Type": "application/json"
}
data = {
    "text": "Hello world",
    "embedding": embedding
}
response = requests.post(url, json=data, headers=headers)
print(response.status_code, response.text)
