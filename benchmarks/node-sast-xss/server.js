const express = require("express");
const app = express();

app.get("/greet", (req, res) => {
  const name = req.query.name || "guest";
  // Intentionally vulnerable to reflected XSS (CWE-79) for benchmark evaluation
  res.send("<h1>Hello " + name + "</h1>");
});

module.exports = app;
