import express from "express";
import path from "path";
import {parseAuthorizationHeader} from "http-auth-utils"
import crypto from "crypto";

const app = express();
const PORT = 8000;
const REALM = "http://localhost:8000/";
const USERNAME = "admin";
const PASSWORD = "password";

// RFC7616 3.3節
/* 
WWW-Authenticate応答ヘッダーフィールド
realm: A1の計算に含まれているため 実質MUST
domain: Webオリジン上の保護空間を示す MAY
nonce: MUST
opaque: OPTIONAL, サーバーがくっつけたら、クライアントはそのまま送り返すべき(SHOULD)
stale: MUSTだったりSHOULDだったり。trueの場合、ブラウザはパスワードを求めなくてすでに保存しているものをつかう。それ以外の場合は、パスワードを求める
algorithm: SHOULD, defaultはMD5
qop: MUST, auth, auth-intの両方または片方が入る
charset: OPTIONAL, 許可される値はUTF-8
userhash: OPTIONAL, defaultはfalse
realm、domain、nonce、opaque、qopは、ダブルクォーテーションをつける
staleおよびalgorithmには、ダブルクォーテーションをつけない
*/
/* 
algorithmの場合
A1 = (username : realm : password)
algorithm-sessの場合
A1 = H(username:realm:password):nonce:cnonce
*/
/*
authの場合
A2 = Method : request-uri
auth-intの場合
A2 = Method : request-uri : H(entity-body)
*/
/*
KDは、データに秘密の値をくっつけてハッシュ化したもの
response = KD(H(A1) : nonce : nc : cnonce : qop : H(A2))
         = H(H(A1) : nonce : nc : cnonce : qop : H(A2))
 */
app.get("/", (req, res) => {
    const authHeader = req.headers.authorization;
    const method = req.method;
    const requestUri = req.originalUrl;
    const requestUri_hoge = req.url;
    console.log(requestUri_hoge);
    console.log(requestUri);
    console.log(method);
    console.log(req.body);
    console.log(req.headers);
    try {
        if (!authHeader) {
            throw new Error("Unauthorized");
        }
        const {type, data} = parseAuthorizationHeader(authHeader);
        if (!data || type !== "Digest") {
            throw new Error("Unauthorized");
        }
        const a1 = `${USERNAME}:${REALM}:${PASSWORD}`;
        const a2 = `${method}:${requestUri}`;
        const h_a1 = crypto.createHash("sha256").update(a1).digest("hex");
        const h_a2 = crypto.createHash("sha256").update(a2).digest("hex");
        const response = `${h_a1}:${data.nonce}:${data.nc}:${data.cnonce}:${data.qop}:${h_a2}`;
        const h_response = crypto.createHash("sha256").update(response).digest("hex");
        console.log("h_response:", h_response);
        if (h_response !== data.response) {
            throw new Error("Unauthorized");
        }
        return res.status(200).sendFile(path.join(import.meta.dirname, "views", "success.html"));
    } catch (error) {
        return res.status(401).set({
            "WWW-Authenticate": `Digest realm="${REALM}", nonce="123456789", algorithm=SHA-256, qop="auth"`
        }).json({error: "Unauthorized"})
    }
})
// RFC7616 3.5節

app.post("/post", (req, res) => {
    const authHeader = req.headers.authorization;
    console.log(authHeader);
    console.log(req.body);
    try {
        if (!authHeader || !authHeader.startsWith("Digest ")) {
            throw new Error("Unauthorized");
        }
        return res.status(200).sendFile(path.join(import.meta.dirname, "views", "success.html"));
    } catch (error) {
        return res.status(401).set({
            "WWW-Authenticate": 'Digest realm="http://localhost:8000/", nonce="1234567890", algorithm=SHA-256, qop="auth-int"'
        }).json({error: "Unauthorized"})
    }
})

app.listen(PORT, () => {
    console.log(`localhost:${PORT}で受信しています`);
})