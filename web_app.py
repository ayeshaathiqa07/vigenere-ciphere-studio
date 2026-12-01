from flask import Flask, jsonify, render_template, request
from cipher_engine import calculate_ic, vigenere_decrypt, vigenere_encrypt

app = Flask(__name__)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/encrypt", methods=["POST"])
def api_encrypt():
    data = request.get_json(force=True)
    plaintext = data.get("plaintext", "")
    keyword = data.get("keyword", "")
    preserve = bool(data.get("preserve_non_alpha", True))

    try:
        ciphertext, key, trace = vigenere_encrypt(plaintext, keyword, preserve)
        return jsonify({
            "ok": True,
            "ciphertext": ciphertext,
            "key": key,
            "period": len(key),
            "plain_ic": round(calculate_ic(plaintext), 4),
            "cipher_ic": round(calculate_ic(ciphertext), 4),
            "trace": trace,
            "shifted_count": len(trace),
        })
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


@app.route("/api/decrypt", methods=["POST"])
def api_decrypt():
    data = request.get_json(force=True)
    ciphertext = data.get("ciphertext", "")
    keyword = data.get("keyword", "")
    preserve = bool(data.get("preserve_non_alpha", True))

    try:
        plaintext, key, restored_count = vigenere_decrypt(ciphertext, keyword, preserve)
        return jsonify({
            "ok": True,
            "plaintext": plaintext,
            "key": key,
            "restored_count": restored_count,
        })
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400


if __name__ == "__main__":
    app.run(debug=True)