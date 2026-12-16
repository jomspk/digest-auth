import express from "express";
import path from "path";

const app = express();
const PORT = 8000;

app.get("/", (_, res) => {
    res.sendFile(path.join(import.meta.dirname, "views", "success.html"));
})

app.listen(PORT, () => {
    console.log(`localhost:${PORT}で受信しています`);
})