const express = require("express");
const router = express.Router();
const userController = require("../controller/user-controller");
const { auth } = require("../middleware/authenticate");

router.post("/register", userController.registerIdEmployee); // ได้
router.post("/login", userController.login);
router.post("/refresh-token", userController.refreshToken);
router.post("/logout", userController.logout);
router.post("/logoutall", userController.logoutAll);
router.get("/datauser", auth, userController.dataUser);

module.exports = router;
