const express = require("express")
const app = express()

app.post("/users", (req, res) => {
  eval(req.body)
})