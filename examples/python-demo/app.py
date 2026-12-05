from flask import Flask
from flask import escape

app = Flask(__name__)


@app.get("/")
def index():
    return {"message": str(escape("<sandbox>"))}


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8080)
