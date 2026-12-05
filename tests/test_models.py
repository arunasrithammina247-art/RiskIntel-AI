
import os
from pathlib import Path
from dotenv import load_dotenv
from openai import OpenAI

load_dotenv(
    Path(__file__).resolve().parents[1] / ".env",
    override=True,
    interpolate=False
)

client = OpenAI(
    base_url=os.environ["LLM_BASE_URL"],
    api_key=os.environ["LLM_API_KEY"],
    timeout=180
)

# Test Gemma 4
print("Testing Gemma 4...")

response = client.chat.completions.create(
    model=os.environ["LLM_MODEL"],
    messages=[
        {
            "role": "user",
            "content": "Explain SQL Injection in one sentence."
        }
    ],
    temperature=0.1,
    max_tokens=512
)

print(response.choices[0].message.content)
print("[PASS] Gemma 4 working")

# Test Nomic embeddings
print("\nTesting Nomic embeddings...")

response = client.embeddings.create(
    model=os.environ["EMBEDDING_MODEL"],
    input=["search_document: SQL Injection vulnerability"]
)

vector = response.data[0].embedding

print("Embedding dimensions:", len(vector))

assert len(vector) == int(os.environ["EMBEDDING_DIM"])

print("[PASS] Nomic embeddings working")
print("\nALL MODEL TESTS PASSED")
