import express from "express";

const app = express();
const PORT = 3000;

app.get("/", async (_, res) => {
    const response =await fetch("http://localhost:8000", {
        method: "GET"
    })
    console.log(response);
    res.send(await response.text());
})

app.listen(PORT, () => {
    console.log(`localhost:${PORT}で受信しています`);
})