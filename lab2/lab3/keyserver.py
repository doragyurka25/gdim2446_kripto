import datetime
import threading
import json
import base64
import os
from datetime import timezone, datetime

CONTROL_TOKEN = os.getenv("CONTROL_TOKEN","")

from flask import Flask, request, jsonify, Response

class KeyServer:
    def __init__(self, clients=None, logs=None):
        self.clients = clients if clients is not None else {}
        self.logs = logs if logs is not None else []
        self.lock = threading.Lock()

    #idobelyeggel ellatott logokat iratok ki
    def _log(self, message):
        timestamp = datetime.now(timezone.utc).isoformat()
        line = f"[{timestamp}] [KeyServer] {message}"
        print(line)
        with self.lock:
            self.logs.append(line)

    #ellenorzom a keres X-Control_Token fejlecet a CONTROL_TOKENnel
    def _check_token(self):
        token = request.headers.get("X-Control-Token")
        return bool(token) and token == CONTROL_TOKEN

    #beolvasom es validalom a requestet
    def parseJSON(self, req):
        
        if not req:
            raise ValueError("No request found")

        try:
            loaded_json = json.loads(req)
        except:
            raise ValueError("Invalid request body")
        
        if not isinstance(loaded_json,dict):
            raise ValueError("loaded_json not an instance of  dictionary")


        client_id = loaded_json.get("client_id")
        url = loaded_json.get("url")
        pubkey = loaded_json.get("pubkey")

        if not isinstance(pubkey,dict):
            raise ValueError("Pubkey not an instance of dict")
        if pubkey is None:
            raise ValueError("Pubkey does not exist")

        n = pubkey.get("n")
        e = pubkey.get("e")

        if not isinstance(client_id, str) or (not isinstance(url,str)):
            raise ValueError("Client_id or url not strings")

        if client_id == "":
            raise ValueError("Client_id is empty")

        if url == "":
            raise ValueError("Url is empty")
        
        if n == None or e == None:
            raise ValueError("Invalid n or e")


        try:
            decoded_n = base64.b64decode(n.encode("ascii"), validate=True)
        except:
            raise ValueError("n not in base64")
        
        if len(decoded_n) == 0 or decoded_n.startswith(b"\x00"):
                raise ValueError("Invalid n")


        try:
            decoded_e = base64.b64decode(e.encode("ascii"), validate=True)
        except:
            raise ValueError("e not in base64")
        
        bigendian = int.from_bytes(decoded_e,"big")

        #ellenorzom ha 0, ha vannak leading zeros vagy ha e kulonbozik 65537-tol
        if len(decoded_e) == 0 or decoded_e.startswith(b"\x00") or bigendian != 65537:
            raise ValueError("Invalid e")

        #elmentem az uj klienst
        with self.lock:
            overwritten = client_id in self.clients
            record = {
                "client_id": client_id,
                "url": url,
                "pubkey": {
                    "n": n,
                    "e": e,
                },
            }
            self.clients[client_id] = record
        
        action = "updated" if overwritten else "registered"
        self._log(f"client_id={client_id} event=register status={action} url={url}")
        return record

    #meghivom a parseJSON-t es ha sikeres visszateritem a 200-ast, kulonben nem
    def register(self):
        reqData = request.get_data(as_text=True)

        try:
            self.parseJSON(reqData)
            return jsonify({"status": "ok"}), 200        
        except ValueError as e:
            self._log(f"client_id=- event=register status=error reason={e}")
            return jsonify({"error": str(e)}), 400

    #lekerem a client_id-ju klienst, vagy 200-at teritek vissza vagy 404-et
    def lookup_client(self, client_id):

        with self.lock:
            record = self.clients.get(client_id)

        if record is None:
            self._log(f"client_id={client_id} event=lookup status=not_found")
            return jsonify({"error": "not found"}), 404

        self._log(f"client_id={client_id} event=lookup status=ok")
        return jsonify(record), 200

    #lekerem a logokat
    def get_logs(self):

        if request.headers.get("X-Control-Token") != CONTROL_TOKEN or not request.headers.get("X-Control-Token"):
            return Response("Unauthorized\n", status=401,mimetype="text/plain")

        with self.lock:
            lines = list(self.logs)

        body = "\n".join(lines) + ("\n" if lines else "")
        return Response(body, status=200, mimetype="text/plain")


app = Flask(__name__)
ks = KeyServer()

app.add_url_rule(
    "/register",
    endpoint="register",
    view_func=ks.register,
    methods=["POST"],
)
app.add_url_rule(
    "/lookup/<client_id>",
    endpoint="lookup_client",
    view_func=ks.lookup_client,
    methods=["GET"],
)

app.add_url_rule(
    "/log",
    endpoint="log",
    view_func=ks.get_logs,
    methods=["GET"]
)

if __name__ == "__main__":
    port = int(os.getenv("PORT", "5000"))
    app.run(host="0.0.0.0", port=port, threaded=True)
