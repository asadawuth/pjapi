const Joi = require("joi");

const USERS_ROLE = ["admin", "sales", "marketing", "analysis"];

const idRegisterSchema = Joi.object({
  firstName: Joi.string().trim().min(1).required(),
  lastName: Joi.string().trim().min(1).required(),
  email: Joi.string().email().trim().required(),
  phone: Joi.string()
    .pattern(/^[0-9]{10}$/)
    .trim()
    .required(),
  password: Joi.string()
    .min(8)
    .max(12)
    .pattern(
      /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)[A-Za-z\d!@#$%^&*()\-_=+\[\]{};:'",.<>/?\\|`~]{8,12}$/
    )
    .trim()
    .required(),
  confirmPassword: Joi.string().valid(Joi.ref("password")).required().strip(),
  position: Joi.string()
    .valid(...USERS_ROLE)
    .required(),
  status: Joi.boolean().default(true),
});

const loginSchema = Joi.object({
  emailOrMobile: Joi.string().required(),
  password: Joi.string().required(),
});

module.exports = { idRegisterSchema, loginSchema };
