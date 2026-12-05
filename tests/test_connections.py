
import os
from pathlib import Path
from dotenv import load_dotenv
from qdrant_client import QdrantClient
from neo4j import GraphDatabase
import psycopg

# Load database configuration
load_dotenv(
    Path(__file__).resolve().parents[1] / ".env",
    override=True,
    interpolate=False
)


# Test Qdrant
def test_qdrant():
    client = QdrantClient(
        url=os.environ["QDRANT_URL"],
        timeout=10
    )

    try:
        collections = client.get_collections()
        print("[PASS] Qdrant connected successfully")
        print("Collections:", len(collections.collections))
    finally:
        client.close()


# Test Neo4j
def test_neo4j():
    with GraphDatabase.driver(
        os.environ["NEO4J_URI"],
        auth=(
            os.environ["NEO4J_USERNAME"],
            os.environ["NEO4J_PASSWORD"]
        ),
        connection_timeout=10
    ) as driver:

        driver.verify_connectivity()

        with driver.session(database="neo4j") as session:
            session.run("RETURN 1 AS status").consume()

        print("[PASS] Neo4j connected successfully")


# Test PostgreSQL
def test_postgres():
    with psycopg.connect(
        host=os.environ["POSTGRES_HOST"],
        port=int(os.environ["POSTGRES_PORT"]),
        dbname=os.environ["POSTGRES_DB"],
        user=os.environ["POSTGRES_USER"],
        password=os.environ["POSTGRES_PASSWORD"],
        connect_timeout=10
    ) as connection:

        with connection.cursor() as cursor:
            cursor.execute("SELECT 1")
            cursor.fetchone()

        print("[PASS] PostgreSQL connected successfully")


# Run all database tests
if __name__ == "__main__":

    print("DATABASE CONNECTION TEST")
    print("-" * 40)

    passed = 0

    tests = [
        ("Qdrant", test_qdrant),
        ("Neo4j", test_neo4j),
        ("PostgreSQL", test_postgres)
    ]

    for name, test in tests:
        try:
            test()
            passed += 1
        except Exception as error:
          print(f"[FAIL] {name}: {type(error).__name__}")
          print(f"Reason: {error}")

    print("-" * 40)
    print(f"Tests passed: {passed}/3")

    if passed == 3:
        print("ALL DATABASE CONNECTIONS SUCCESSFUL")
    else:
        print("DATABASE CONNECTION TEST FAILED")

    raise SystemExit(0 if passed == 3 else 1)
