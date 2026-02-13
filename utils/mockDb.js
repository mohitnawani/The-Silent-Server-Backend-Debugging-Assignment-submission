const getSecretFromDB = async () => {
  // Simulate DB latency
  await new Promise((resolve) => setTimeout(resolve, 120));

  const secret =
    process.env.APPLICATION_SECRET || process.env.JWT_SECRET;

  if (!secret || secret.trim() === "") {
    console.error(
      "Mock DB error: Missing APPLICATION_SECRET or JWT_SECRET env var."
    );

    throw new Error(
      "Mock DB error: missing secret env var for token generation."
    );
  }

  console.log("Secret successfully fetched from Mock DB");

  return secret;
};

module.exports = { getSecretFromDB };
