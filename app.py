# pylint: disable=unused-import

import argparse
import binascii
import io

import os
import psycopg2

def is_fresh_scan(uid_hex, read_ctr):
    db_url = os.environ.get("DATABASE_URL")
    if not db_url:
        return True  # Skip check if no database is connected

    conn = psycopg2.connect(db_url)
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS tag_scans (
            uid TEXT PRIMARY KEY,
            last_counter INTEGER NOT NULL
        );
    """)
    cur.execute("SELECT last_counter FROM tag_scans WHERE uid = %s;", (uid_hex,))
    row = cur.fetchone()

    if row is None:
        cur.execute("INSERT INTO tag_scans (uid, last_counter) VALUES (%s, %s);", (uid_hex, read_ctr))
        is_valid = True
    elif read_ctr > row[0]:
        cur.execute("UPDATE tag_scans SET last_counter = %s WHERE uid = %s;", (read_ctr, uid_hex))
        is_valid = True
    else:
        is_valid = False

    conn.commit()
    cur.close()
    conn.close()
    return is_valid
    
def render_result_page(is_authentic, uid_hex, counter):
    if is_authentic:
        color = "#16a34a"
        title = "Authenticated"
        message = "This product is genuine and verified."
        logo = """
        <svg width="96" height="96" viewBox="0 0 24 24" fill="none" stroke="#16a34a" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
          <path d="m9 12 2 2 4-4"/>
        </svg>"""
    else:
        color = "#dc2626"
        title = "Clone Detected"
        message = "Warning: This tag link has already been used or duplicated."
        logo = """
        <svg width="96" height="96" viewBox="0 0 24 24" fill="none" stroke="#dc2626" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
          <circle cx="12" cy="12" r="10"/>
          <line x1="15" y1="9" x2="9" y2="15"/>
          <line x1="9" y1="9" x2="15" y2="15"/>
        </svg>"""

    return f"""<!DOCTYPE html>
<html>
<head>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title}</title>
  <style>
    body {{ font-family: Arial, sans-serif; background: #f3f4f6; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; }}
    .card {{ background: white; padding: 36px 28px; border-radius: 16px; box-shadow: 0 4px 16px rgba(0,0,0,0.1); text-align: center; max-width: 340px; width: 90%; }}
    h1 {{ color: {color}; margin: 16px 0 8px; font-size: 26px; }}
    p {{ color: #4b5563; font-size: 15px; line-height: 1.5; }}
    .meta {{ margin-top: 20px; padding-top: 16px; border-top: 1px solid #e5e7eb; font-size: 13px; color: #6b7280; }}
  </style>
</head>
<body>
  <div class="card">
    {logo}
    <h1>{title}</h1>
    <p>{message}</p>
    <div class="meta">Tag ID: {uid_hex.upper()}<br>Scan Count: #{counter}</div>
  </div>
</body>
</html>"""

from flask import Flask, jsonify, render_template, request
from werkzeug.exceptions import BadRequest

from config import (
    CTR_PARAM,
    ENC_FILE_DATA_PARAM,
    ENC_PICC_DATA_PARAM,
    REQUIRE_LRP,
    SDMMAC_PARAM,
    MASTER_KEY,
    UID_PARAM,
    DERIVE_MODE,
)

if DERIVE_MODE == "legacy":
    from libsdm.legacy_derive import derive_tag_key, derive_undiversified_key
elif DERIVE_MODE == "standard":
    from libsdm.derive import derive_tag_key, derive_undiversified_key
else:
    raise RuntimeError("Invalid DERIVE_MODE.")

from libsdm.sdm import (
    EncMode,
    InvalidMessage,
    ParamMode,
    decrypt_sun_message,
    validate_plain_sun,
)

app = Flask(__name__)
app.config['JSONIFY_PRETTYPRINT_REGULAR'] = True


@app.errorhandler(400)
def handler_bad_request(err):
    return render_template('error.html', code=400, msg=str(err)), 400


@app.errorhandler(403)
def handler_forbidden(err):
    return render_template('error.html', code=403, msg=str(err)), 403


@app.errorhandler(404)
def handler_not_found(err):
    return render_template('error.html', code=404, msg=str(err)), 404


@app.context_processor
def inject_demo_mode():
    demo_mode = MASTER_KEY == (b"\x00" * 16)
    return {"demo_mode": demo_mode}


@app.route('/')
def sdm_main():
    """
    Main page with a few examples.
    """
    return render_template('sdm_main.html')


# pylint:  disable=too-many-branches
def parse_parameters():
    arg_e = request.args.get('e')
    if arg_e:
        param_mode = ParamMode.BULK

        try:
            e_b = binascii.unhexlify(arg_e)
        except binascii.Error:
            raise BadRequest("Failed to decode parameters.") from None

        e_buf = io.BytesIO(e_b)

        if (len(e_b) - 8) % 16 == 0:
            # using AES (16 byte PICCEncData)
            file_len = len(e_b) - 16 - 8
            enc_picc_data_b = e_buf.read(16)

            if file_len > 0:
                enc_file_data_b = e_buf.read(file_len)
            else:
                enc_file_data_b = None

            sdmmac_b = e_buf.read(8)
        elif (len(e_b) - 8) % 16 == 8:
            # using LRP (24 byte PICCEncData)
            file_len = len(e_b) - 24 - 8
            enc_picc_data_b = e_buf.read(24)

            if file_len > 0:
                enc_file_data_b = e_buf.read(file_len)
            else:
                enc_file_data_b = None

            sdmmac_b = e_buf.read(8)
        else:
            raise BadRequest("Incorrect length of the dynamic parameter.")
    else:
        param_mode = ParamMode.SEPARATED
        enc_picc_data = request.args.get(ENC_PICC_DATA_PARAM)
        enc_file_data = request.args.get(ENC_FILE_DATA_PARAM)
        sdmmac = request.args.get(SDMMAC_PARAM)

        if not enc_picc_data:
            raise BadRequest(f"Parameter {ENC_PICC_DATA_PARAM} is required")

        if not sdmmac:
            raise BadRequest(f"Parameter {SDMMAC_PARAM} is required")

        try:
            enc_file_data_b = None
            enc_picc_data_b = binascii.unhexlify(enc_picc_data)
            sdmmac_b = binascii.unhexlify(sdmmac)

            if enc_file_data:
                enc_file_data_b = binascii.unhexlify(enc_file_data)
        except binascii.Error:
            raise BadRequest("Failed to decode parameters.") from None

    return param_mode, enc_picc_data_b, enc_file_data_b, sdmmac_b


@app.route('/tagpt')
def sdm_info_plain():
    """
    Return HTML
    """
    return _internal_tagpt()


@app.route('/api/tagpt')
def sdm_api_info_plain():
    """
    Return JSON
    """
    try:
        return _internal_tagpt(force_json=True)
    except BadRequest as err:
        return jsonify({"error": str(err)}), 400


def _internal_tagpt(force_json=False):
    try:
        uid = binascii.unhexlify(request.args[UID_PARAM])
        read_ctr = binascii.unhexlify(request.args[CTR_PARAM])
        cmac = binascii.unhexlify(request.args[SDMMAC_PARAM])
    except binascii.Error:
        raise BadRequest("Failed to decode parameters.") from None

    try:
        sdm_file_read_key = derive_tag_key(MASTER_KEY, uid, 2)
        res = validate_plain_sun(uid=uid,
                                 read_ctr=read_ctr,
                                 sdmmac=cmac,
                                 sdm_file_read_key=sdm_file_read_key)
    except InvalidMessage:
        raise BadRequest("Invalid message (most probably wrong signature).") from None

    if REQUIRE_LRP and res['encryption_mode'] != EncMode.LRP:
        raise BadRequest("Invalid encryption mode, expected LRP.")

    if request.args.get("output") == "json" or force_json:
        return jsonify({
            "uid": res['uid'].hex().upper(),
            "read_ctr": res['read_ctr'],
            "enc_mode": res['encryption_mode'].name
        })

    return render_template('sdm_info.html',
                           encryption_mode=res['encryption_mode'].name,
                           uid=res['uid'],
                           read_ctr_num=res['read_ctr'])


@app.route('/webnfc')
def sdm_webnfc():
    return render_template('sdm_webnfc.html')


@app.route('/tagtt')
def sdm_info_tt():
    return _internal_sdm(with_tt=True)


@app.route('/api/tagtt')
def sdm_api_info_tt():
    try:
        return _internal_sdm(with_tt=True, force_json=True)
    except BadRequest as err:
        return jsonify({"error": str(err)})


@app.route('/tag')
def sdm_info():
    return _internal_sdm(with_tt=False)


@app.route('/api/tag')
def sdm_api_info():
    try:
        return _internal_sdm(with_tt=False, force_json=True)
    except BadRequest as err:
        return jsonify({"error": str(err)})


# pylint:  disable=too-many-branches, too-many-statements, too-many-locals
def _internal_sdm(with_tt=False, force_json=False):
    """
    SUN decrypting/validating endpoint.
    """
    param_mode, enc_picc_data_b, enc_file_data_b, sdmmac_b = parse_parameters()

    try:
        res = decrypt_sun_message(param_mode=param_mode,
                                  sdm_meta_read_key=derive_undiversified_key(MASTER_KEY, 1),
                                  sdm_file_read_key=lambda uid: derive_tag_key(MASTER_KEY, uid, 2),
                                  picc_enc_data=enc_picc_data_b,
                                  sdmmac=sdmmac_b,
                                  enc_file_data=enc_file_data_b)
    except InvalidMessage:
        raise BadRequest("Invalid message (most probably wrong signature).") from InvalidMessage

    if REQUIRE_LRP and res['encryption_mode'] != EncMode.LRP:
        raise BadRequest("Invalid encryption mode, expected LRP.")

    picc_data_tag = res['picc_data_tag']
    uid = res['uid']
    read_ctr_num = res['read_ctr']
    file_data = res['file_data']
    encryption_mode = res['encryption_mode'].name

    file_data_utf8 = ""
    tt_status_api = ""
    tt_status = ""
    tt_color = ""

    if res['file_data']:
        if param_mode == ParamMode.BULK:
            file_data_len = file_data[2]
            file_data_unpacked = file_data[3:3 + file_data_len]
        else:
            file_data_unpacked = file_data

        file_data_utf8 = file_data_unpacked.decode('utf-8', 'ignore')

        if with_tt:
            tt_perm_status = file_data[0:1].decode('ascii', 'replace')
            tt_cur_status = file_data[1:2].decode('ascii', 'replace')

            if tt_perm_status == 'C' and tt_cur_status == 'C':
                tt_status_api = 'secure'
                tt_status = 'OK (not tampered)'
                tt_color = 'green'
            elif tt_perm_status == 'O' and tt_cur_status == 'C':
                tt_status_api = 'tampered_closed'
                tt_status = 'Tampered! (loop closed)'
                tt_color = 'red'
            elif tt_perm_status == 'O' and tt_cur_status == 'O':
                tt_status_api = 'tampered_open'
                tt_status = 'Tampered! (loop open)'
                tt_color = 'red'
            elif tt_perm_status == 'I' and tt_cur_status == 'I':
                tt_status_api = 'not_initialized'
                tt_status = 'Not initialized'
                tt_color = 'orange'
            elif tt_perm_status == 'N' and tt_cur_status == 'T':
                tt_status_api = 'not_supported'
                tt_status = 'Not supported by the tag'
                tt_color = 'orange'
            else:
                tt_status_api = 'unknown'
                tt_status = 'Unknown'
                tt_color = 'orange'

    if request.args.get("output") == "json" or force_json:
        return jsonify({
            "uid": uid.hex().upper(),
            "file_data": file_data.hex() if file_data else None,
            "read_ctr": read_ctr_num,
            "tt_status": tt_status_api,
            "enc_mode": encryption_mode
        })

    if not is_fresh_scan(uid.hex(), read_ctr_num):
        return render_result_page(False, uid.hex(), read_ctr_num), 403

    return render_result_page(True, uid.hex(), read_ctr_num)
    
    return render_template('sdm_info.html',
                           encryption_mode=encryption_mode,
                           picc_data_tag=picc_data_tag,
                           uid=uid,
                           read_ctr_num=read_ctr_num,
                           file_data=file_data,
                           file_data_utf8=file_data_utf8,
                           tt_status=tt_status,
                           tt_color=tt_color)

@app.route('/add-iso')
def add_iso15693():
    uid = request.args.get('uid', '').strip().upper()
    if not uid:
        return "Missing UID. Use /add-iso?uid=YOUR_TAG_UID", 400

    conn = psycopg2.connect(os.environ['DATABASE_URL'])
    cur = conn.cursor()
    try:
        cur.execute("""
            ALTER TABLE tag_scans
              ADD COLUMN IF NOT EXISTS tag_type VARCHAR(20) NOT NULL DEFAULT 'NTAG424',
              ADD COLUMN IF NOT EXISTS status   VARCHAR(20) NOT NULL DEFAULT 'ACTIVE';
        """)
        cur.execute("""
            INSERT INTO tag_scans (uid, last_counter, tag_type, status)
            VALUES (%s, 0, 'ISO15693', 'ACTIVE')
            ON CONFLICT (uid) DO UPDATE
            SET tag_type = 'ISO15693', status = 'ACTIVE';
        """, (uid,))
        conn.commit()
        return f"Success! ISO 15693 tag {uid} is now active in the database."
    finally:
        cur.close()
        conn.close()

@app.route('/verify-uid')
def verify_iso15693():
    uid = request.args.get('uid', '').strip().upper()
    if not uid:
        return render_result_page(False, "MISSING", 0), 400

    conn = psycopg2.connect(os.environ['DATABASE_URL'])
    cur = conn.cursor()
    try:
        cur.execute(
            "SELECT last_counter, status FROM tag_scans WHERE UPPER(uid) = %s AND tag_type = 'ISO15693'",
            (uid,)
        )
        row = cur.fetchone()
        if row is None or row[1] != 'ACTIVE':
            return render_result_page(False, uid, 0), 403

        new_count = row[0] + 1
        cur.execute("UPDATE tag_scans SET last_counter = %s WHERE UPPER(uid) = %s", (new_count, uid))
        conn.commit()
        return render_result_page(True, uid, new_count)
    finally:
        cur.close()
        conn.close()

@app.route('/scanner')
def scanner_page():
    return """<!DOCTYPE html>
<html>
<head>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>NFC Tag Scanner</title>
  <style>
    body { font-family: Arial, sans-serif; background: #f3f4f6; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; }
    .card { background: white; padding: 32px 24px; border-radius: 16px; box-shadow: 0 4px 16px rgba(0,0,0,0.1); text-align: center; max-width: 360px; width: 90%; }
    h1 { color: #111827; font-size: 22px; margin-bottom: 10px; }
    p { color: #4b5563; font-size: 14px; margin-bottom: 20px; }
    button { background: #2563eb; color: white; border: none; padding: 14px 20px; border-radius: 10px; font-size: 16px; font-weight: bold; width: 100%; cursor: pointer; }
    button:disabled { background: #9ca3af; }
    #status { margin-top: 16px; font-size: 14px; font-weight: bold; color: #1f2937; min-height: 20px; }
    .divider { margin: 22px 0 14px; border-top: 1px solid #e5e7eb; padding-top: 14px; font-size: 12px; color: #6b7280; }
    input { width: 100%; padding: 10px; border: 1px solid #d1d5db; border-radius: 8px; box-sizing: border-box; margin-bottom: 10px; font-size: 14px; text-transform: uppercase; }
    .secondary { background: #374151; padding: 10px; font-size: 14px; }
  </style>
</head>
<body>
  <div class="card">
    <h1>ISO 15693 Verifier</h1>
    <p>Tap "Start Scanning", then hold your locked NFC tag against the back of your phone.</p>
    <button id="scanBtn">Start Scanning</button>
    <div id="status"></div>

    <div class="divider">Or use a USB reader / manual UID</div>
    <form action="/verify-uid" method="get">
      <input type="text" name="uid" placeholder="Enter 16-char UID" required>
      <button type="submit" class="secondary">Verify UID</button>
    </form>
  </div>

  <script>
    const scanBtn = document.getElementById('scanBtn');
    const statusEl = document.getElementById('status');

    scanBtn.addEventListener('click', async () => {
      if (!('NDEFReader' in window)) {
        statusEl.style.color = '#dc2626';
        statusEl.textContent = 'Web NFC is only supported in Chrome on Android.';
        return;
      }

      try {
        const ndef = new NDEFReader();
        await ndef.scan();
        scanBtn.disabled = true;
        scanBtn.textContent = 'Listening for Tag...';
        statusEl.style.color = '#2563eb';
        statusEl.textContent = 'Ready! Hold your NFC tag near the phone.';

        ndef.onreading = (event) => {
          const rawUid = event.serialNumber || '';
          const cleanUid = rawUid.replace(/[^a-fA-F0-9]/g, '').toUpperCase();

          if (!cleanUid) {
            statusEl.style.color = '#dc2626';
            statusEl.textContent = 'Tag detected, but no UID was returned.';
            return;
          }

          statusEl.style.color = '#16a34a';
          statusEl.textContent = 'Found UID: ' + cleanUid + '. Verifying...';
          window.location.href = '/verify-uid?uid=' + encodeURIComponent(cleanUid);
        };

        ndef.onreadingerror = () => {
          statusEl.style.color = '#dc2626';
          statusEl.textContent = 'Could not read tag. Hold it steady and try again.';
        };
      } catch (err) {
        statusEl.style.color = '#dc2626';
        statusEl.textContent = 'Error: ' + err.message;
      }
    });
  </script>
</body>
</html>"""

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='OTA NFC Server')
    parser.add_argument('--host', type=str, nargs='?', help='address to listen on')
    parser.add_argument('--port', type=int, nargs='?', help='port to listen on')

    args = parser.parse_args()

    app.run(host=args.host, port=args.port)
