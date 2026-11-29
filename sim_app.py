import io
import streamlit as st
from PIL import Image, PngImagePlugin
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

MODES = ("ECB", "CBC", "CTR")


# ---- same crypto core as aes_image_app.py (no GUI) ----
def generate_key(bits=256):
    return get_random_bytes(bits // 8)


def load_rgb(source):
    img = Image.open(source)
    if img.mode in ("RGBA", "LA") or "transparency" in img.info:
        img = img.convert("RGBA")
        background = Image.new("RGBA", img.size, (255, 255, 255, 255))
        background.alpha_composite(img)
        img = background
    return img.convert("RGB")


def encrypt_image(img, key, mode):
    width, height = img.size
    data = img.tobytes()
    iv = b""
    if mode == "ECB":
        ct = AES.new(key, AES.MODE_ECB).encrypt(pad(data, AES.block_size))
    elif mode == "CBC":
        iv = get_random_bytes(16)
        ct = AES.new(key, AES.MODE_CBC, iv).encrypt(pad(data, AES.block_size))
    else:  # CTR
        iv = get_random_bytes(8)
        ct = AES.new(key, AES.MODE_CTR, nonce=iv).encrypt(data)
    row = width * 3
    rows = -(-len(ct) // row)
    buf = ct + bytes(rows * row - len(ct))
    cipher_img = Image.frombytes("RGB", (width, rows), buf)
    meta = {"aes_mode": mode, "aes_iv": iv.hex(), "orig_width": str(width),
            "orig_height": str(height), "ct_len": str(len(ct))}
    return cipher_img, meta


def decrypt_image(cipher_img, meta, key, mode):
    """Decrypts using the mode chosen by the user (not the one in the file)."""
    iv = bytes.fromhex(meta["aes_iv"])
    width, height = int(meta["orig_width"]), int(meta["orig_height"])
    ct = cipher_img.convert("RGB").tobytes()[:int(meta["ct_len"])]
    if mode == "ECB":
        data = unpad(AES.new(key, AES.MODE_ECB).decrypt(ct), AES.block_size)
    elif mode == "CBC":
        data = unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(ct), AES.block_size)
    else:
        data = AES.new(key, AES.MODE_CTR, nonce=iv).decrypt(ct)
    return Image.frombytes("RGB", (width, height), data)


def png_bytes(img, meta=None):
    info = None
    if meta:
        info = PngImagePlugin.PngInfo()
        for k, v in meta.items():
            info.add_text(k, v)
    buf = io.BytesIO()
    img.save(buf, "PNG", pnginfo=info)
    return buf.getvalue()


# ---- key handling (kept in the session) ----
def new_key():
    st.session_state.key_hex = generate_key(int(st.session_state.bits)).hex()


if "bits" not in st.session_state:
    st.session_state.bits = 256
if "key_hex" not in st.session_state:
    new_key()

st.title("AES Image Encryption Simulation")

st.subheader("1. Key")
c1, c2 = st.columns([1, 2])
c1.selectbox("Key size (bits)", [128, 192, 256], key="bits")
c2.write("")
c2.button("Generate new key", on_click=new_key)
st.text_input("Key (hex) - paste your saved key here to decrypt later",
              key="key_hex")
try:
    key = bytes.fromhex(st.session_state.key_hex.strip())
    key_ok = len(key) in (16, 24, 32)
except ValueError:
    key_ok = False
if key_ok:
    st.download_button("Download key", st.session_state.key_hex.strip(),
                       file_name="aes_key.key")
else:
    st.error("The key must be 32, 48 or 64 hex characters.")

tab_enc, tab_dec = st.tabs(["Encrypt", "Decrypt"])

# ---------------- ENCRYPT ----------------
with tab_enc:
    plain_file = st.file_uploader("Choose a plaintext image",
                                  type=["png", "jpg", "jpeg", "bmp"], key="enc_up")
    mode_e = st.radio("Mode", MODES, horizontal=True, key="mode_e")
    if st.button("Encrypt", disabled=not (key_ok and plain_file)):
        img = load_rgb(plain_file)
        cipher_img, meta = encrypt_image(img, key, mode_e)
        st.session_state.enc_result = {
            "plain": img, "cipher": cipher_img, "mode": mode_e,
            "png": png_bytes(cipher_img, meta),
            "name": plain_file.name.rsplit(".", 1)[0] + "_%s_encrypted.png" % mode_e,
        }
    r = st.session_state.get("enc_result")
    if r:
        a, b = st.columns(2)
        a.image(r["plain"], caption="Plaintext")
        b.image(r["cipher"], caption="Ciphertext (%s)" % r["mode"])
        st.download_button("Download encrypted image", r["png"],
                           file_name=r["name"], mime="image/png")
        st.caption("Keep the downloaded file as it is. Do not convert it to JPEG "
                   "and do not edit it, or decryption will fail.")

# ---------------- DECRYPT ----------------
with tab_dec:
    cipher_file = st.file_uploader("Choose an encrypted image (PNG)",
                                   type=["png"], key="dec_up")
    mode_d = st.radio("Mode (choose the same mode used for encryption)",
                      MODES, horizontal=True, key="mode_d")
    original_file = st.file_uploader("Optional: the original image, to verify "
                                     "the result",
                                     type=["png", "jpg", "jpeg", "bmp"], key="orig_up")
    if st.button("Decrypt", disabled=not (key_ok and cipher_file)):
        try:
            cimg = Image.open(io.BytesIO(cipher_file.getvalue()))
            meta = dict(cimg.text)
            cimg.load()
            file_mode = meta.get("aes_mode", "?")
            plain = decrypt_image(cimg, meta, key, mode_d)
            res = {"cipher": cimg, "plain": plain, "png": png_bytes(plain),
                   "file_mode": file_mode, "mode": mode_d, "error": None}
            if original_file:
                res["match"] = load_rgb(original_file).tobytes() == plain.tobytes()
        except Exception as e:
            res = {"error": str(e), "mode": mode_d,
                   "file_mode": locals().get("file_mode", "?")}
        st.session_state.dec_result = res
    r = st.session_state.get("dec_result")
    if r:
        if r["file_mode"] != "?" and r["file_mode"] != r["mode"]:
            st.warning("You selected %s, but this file was encrypted with %s."
                       % (r["mode"], r["file_mode"]))
        if r["error"]:
            st.error("Decryption failed (wrong key, wrong mode or damaged file): "
                     + r["error"])
        else:
            a, b = st.columns(2)
            a.image(r["cipher"], caption="Encrypted input")
            b.image(r["plain"], caption="Decrypted (%s)" % r["mode"])
            if "match" in r:
                if r["match"]:
                    st.success("Identical to the original image.")
                else:
                    st.error("NOT identical to the original image "
                             "(wrong key or wrong mode gives noise).")
            st.download_button("Download decrypted image", r["png"],
                               file_name="decrypted.png", mime="image/png")
