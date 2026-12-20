import express from "express";
import path from "path";
import {parseAuthorizationHeader} from "http-auth-utils"
import crypto from "crypto";

const app = express();
const PORT = 8000;
const REALM = "http://localhost:8000/";
const USERNAME = "admin";
const PASSWORD = "password";
const NONCE_LIFE = 1000 * 30; // 30秒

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
realm、domain、nonce、opaque、qopは、引用符が必要
staleおよびalgorithmは、引用符が不必要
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

const nonceLife = {nonce: "", timestamp: 0, nc: 0};

const verifyDigest = (data: Record<string, string>, method: string, requestUri: string, nonce: string, nc: number): {response: string, rspauth: string} => {
    const a1 = `${USERNAME}:${REALM}:${PASSWORD}`;
    const a2 = `${method}:${requestUri}`;
    const aa2 = `:${requestUri}`;
    const nc_string = nc.toString(16).padStart(8, "0");
    const h_a1 = crypto.createHash("sha256").update(a1).digest("hex");
    const h_a2 = crypto.createHash("sha256").update(a2).digest("hex");
    const h_aa2 = crypto.createHash("sha256").update(aa2).digest("hex");
    const response = `${h_a1}:${nonce}:${nc_string}:${data.cnonce}:${data.qop}:${h_a2}`;
    const h_response = crypto.createHash("sha256").update(response).digest("hex");
    const rspauth = `${h_a1}:${nonce}:${nc_string}:${data.cnonce}:${data.qop}:${h_aa2}`;
    const h_rspauth = crypto.createHash("sha256").update(rspauth).digest("hex");
    return {response: h_response, rspauth: h_rspauth};
}

app.get("/", (req, res) => {
    const authHeader = req.headers.authorization;
    const method = req.method;
    const requestUri = req.originalUrl;
    try {
        if (!authHeader) {
            throw new Error("Unauthorized");
        }
        const {type, data} = parseAuthorizationHeader(authHeader);
        if (!data || type !== "Digest") {
            throw new Error("Unauthorized");
        }
        nonceLife.nc++;
        const {response, rspauth} = verifyDigest(data, method, requestUri, nonceLife.nonce, nonceLife.nc);
        if (data.response !== response) {
            throw new Error("Unauthorized");
        }
        if (Date.now() - nonceLife.timestamp > NONCE_LIFE) {
            throw new Error("Nonce expired");
        }
        res.status(200).set({
            "Authentication-Info": `qop=auth, rspauth="${rspauth}", cnonce="${data.cnonce}", nc=${data.nc}`
        }).sendFile(path.join(import.meta.dirname, "views", "success.html"));
    } catch (error) {
        const nonce = crypto.randomBytes(16).toString("hex");
        nonceLife.nonce = nonce;
        nonceLife.timestamp = Date.now();
        nonceLife.nc = 1;
        if (error instanceof Error) {
            if (error.message === "Nonce expired") {
                return res.status(401).set({
                    "WWW-Authenticate": `Digest realm="${REALM}", nonce="${nonce}", algorithm=SHA-256, qop="auth", stale=true`
                }).json({error: "Unauthorized"})
            }
        }
        return res.status(401).set({
                "WWW-Authenticate": `Digest realm="${REALM}", nonce="${nonce}", algorithm=SHA-256, qop="auth"`
            }).json({error: "Unauthorized"})
    }
})
// RFC7616 3.5節
/*
Authentication-Info: 使うのではあれば、以下に従って情報を入れる。 MAY
nextnonce: これを入れると、クライアントは次のリクエストでこのnonceを使う MAY
qop: クライアントによって、送信されたqopパラメータを使うべき SHOULD
rspauth: authとauth-intでA2の計算が変わってくる。この計算ができるということはA1の計算ができることが保証される。 MUST
authの場合
A2 = (:request-uri)
auth-intの場合
A2=(:request-uri:H(entity-body))
cnonce, nc: クライアントが送ってきた値を使う。MUST

nextnonce, rspauth, cnonceは引用符が必要
qopとncは、引用符が不必要
*/

app.listen(PORT, () => {
    console.log(`localhost:${PORT}で受信しています`);
})