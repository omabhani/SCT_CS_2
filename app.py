from flask import Flask, render_template, request, send_from_directory
from PIL import Image
import hashlib
import random
import os
from werkzeug.utils import secure_filename

app = Flask(__name__)

UPLOAD_FOLDER = "static/output"
if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

# ---------- Encryption/Decryption Functions ----------

def key_to_seed(key):
    h = hashlib.sha256(key.encode("utf-8")).digest()
    val = 0
    for i in range(8):
        val = (val << 8) | h[i]
    return val

def xor_bytes_from_key(key, length):
    base = hashlib.sha256(key.encode("utf-8")).digest()
    out = bytearray()
    i = 0
    while len(out) < length:
        nbytes = max(2, (i.bit_length() + 7) // 8)
        counter_bytes = i.to_bytes(nbytes, byteorder='big')
        chunk = hashlib.sha256(base + counter_bytes).digest()
        out.extend(chunk)
        i += 1
    return out[:length]

def encrypt_image(img, key):
    if img.mode not in ("RGB", "RGBA", "L"):
        img = img.convert("RGB")
    pixels = list(img.getdata())
    n = len(pixels)

    seed = key_to_seed(key)
    rng = random.Random(seed)
    indices = list(range(n))
    rng.shuffle(indices)

    permuted = [pixels[i] for i in indices]

    channels = len(permuted[0]) if isinstance(permuted[0], tuple) else 1
    xor_stream = xor_bytes_from_key(key, n * channels)
    encrypted_pixels = []
    for i, p in enumerate(permuted):
        off = i * channels
        if channels == 1:
            encrypted_pixels.append(p ^ xor_stream[off])
        else:
            encrypted_pixels.append(tuple(v ^ xor_stream[off + j] for j, v in enumerate(p)))

    enc_img = Image.new(img.mode, img.size)
    enc_img.putdata(encrypted_pixels)
    return enc_img, indices

def decrypt_image(enc_img, key, indices):
    pixels = list(enc_img.getdata())
    n = len(pixels)
    channels = len(pixels[0]) if isinstance(pixels[0], tuple) else 1
    xor_stream = xor_bytes_from_key(key, n * channels)

    intermediate = []
    for i, p in enumerate(pixels):
        off = i * channels
        if channels == 1:
            intermediate.append(p ^ xor_stream[off])
        else:
            intermediate.append(tuple(v ^ xor_stream[off + j] for j, v in enumerate(p)))

    orig_pixels = [None] * n
    for i, idx in enumerate(indices):
        orig_pixels[idx] = intermediate[i]

    dec_img = Image.new(enc_img.mode, enc_img.size)
    dec_img.putdata(orig_pixels)
    return dec_img

# ---------- Routes ----------

@app.route("/", methods=["GET", "POST"])
def index():
    result_file = None
    if request.method == "POST":
        key = request.form.get("key")
        action = request.form.get("action")
        file = request.files["image"]

        if file and key:
            filename = secure_filename(file.filename)
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            file.save(filepath)
            img = Image.open(filepath)

            if action == "encrypt":
                enc_img, permutation = encrypt_image(img, key)
                out_file = "enc_" + filename
                enc_img.save(os.path.join(app.config['UPLOAD_FOLDER'], out_file))

                # Save permutation to a txt file
                perm_file = os.path.join(app.config['UPLOAD_FOLDER'], out_file + ".perm.txt")
                with open(perm_file, "w") as f:
                    f.write(",".join(map(str, permutation)))

                result_file = out_file

            elif action == "decrypt":
                # Load permutation file
                perm_file = filepath + ".perm.txt"
                if not os.path.exists(perm_file):
                    perm_file = os.path.join(app.config['UPLOAD_FOLDER'], "enc_" + filename + ".perm.txt")
                if os.path.exists(perm_file):
                    with open(perm_file, "r") as f:
                        permutation = list(map(int, f.read().split(",")))
                    dec_img = decrypt_image(img, key, permutation)
                    out_file = "dec_" + filename
                    dec_img.save(os.path.join(app.config['UPLOAD_FOLDER'], out_file))
                    result_file = out_file
                else:
                    result_file = None
                    print("Permutation file not found. Decryption cannot proceed.")

    return render_template("index.html", result_file=result_file)

@app.route("/download/<filename>")
def download_file(filename):
    return send_from_directory(app.config['UPLOAD_FOLDER'], filename, as_attachment=True)

if __name__ == "__main__":
    app.run(debug=True)
