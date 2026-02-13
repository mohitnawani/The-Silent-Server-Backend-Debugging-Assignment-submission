const crypto = require("crypto");
const { getSecretFromDB } = require("./mockDb");

const generateToken = async (email) => {
  try {
    const secret = await getSecretFromDB();

    if (!email) {
      throw new Error("Email is required to generate token");
    }

    return crypto
      .createHmac("sha256", secret)
      .update(email)
      .digest("base64");
  } catch (error) {
    console.error("Token generation error:", error.message);
    throw error; // ✅ IMPORTANT: re-throw error
  }
};

module.exports = { generateToken };
