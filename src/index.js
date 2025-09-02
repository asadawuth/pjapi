require("dotenv").config();
const express = require("express");
const cors = require("cors");
const cookieParser = require("cookie-parser");
const morgan = require("morgan");
const rateLimitMiddlewear = require("./middleware/rate-limit.js");
const errorMiddlewear = require("./middleware/error.js");
const notFoundMiddlewear = require("./middleware/error-pathnotfound.js");
const userRoute = require("./route/user-route.js");
const app = express();
app.use(cookieParser());
app.use(rateLimitMiddlewear);
app.use(morgan("dev"));
app.use(
  cors({
    origin: "http://localhost:5173",
    credentials: true,
  })
);
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static("public"));
app.use("/user", userRoute);
app.use(notFoundMiddlewear);
app.use(errorMiddlewear);
const PORT = process.env.PORT;
app.listen(PORT, () => console.log(`Server on ${PORT}`));
