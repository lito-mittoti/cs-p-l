# Laboratory Work 3 (Variant 7)

- **Domain:** Incident Response Time Tracking API
- **Unit:** `minutes` (finite float `>= 0`)
- **Threshold:** `30.0` minutes
- **Categories:** `account` (1), `network` (2), `endpoint` (3)

## Installation

```bash
pip install -r requirements.txt
```

## Database Initialization and Seeding

```bash
python -m labs.lab03.database
python -m labs.lab03.seed
```

## Run the API Server

```bash
uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000
```

Interactive Swagger UI documentation: `http://127.0.0.1:8000/docs`.

## Example Requests (curl)

```bash
# Health check, metadata, and categories
curl -i "http://127.0.0.1:8000/ping"
curl -i "http://127.0.0.1:8000/student"
curl -i "http://127.0.0.1:8000/categories"

# Filtered and paginated records
curl -i "http://127.0.0.1:8000/records?category_id=1&status=new&min_value=10&limit=5&offset=0"

# Create a record (201 Created)
curl -i -X POST "http://127.0.0.1:8000/records" \
  -H "Content-Type: application/json" \
  -d '{"code":"V07-TEST","title":"Test incident response","category_id":1,"value":22.5,"status":"new"}'

# Atomic bulk rollback check on duplicate code V07-01 (409 Conflict)
curl -i -X POST "http://127.0.0.1:8000/records/bulk" \
  -H "Content-Type: application/json" \
  -d '[{"code":"V07-ROLLBACK","title":"First batch item","category_id":1,"value":15.0,"status":"new"},{"code":"V07-01","title":"Duplicate existing code","category_id":2,"value":20.0,"status":"new"}]'
```

## Code Style Checks

```bash
ruff check labs/lab03
ruff format --check labs/lab03
```
