import express from "express";
import jwt from "jsonwebtoken";
import dotenv from "dotenv";

dotenv.config();
const app = express();
app.use(express.json());

// Dummy user database (replace with actual DB if needed)
const users = [
  { id: 1, username: "admin", password: "admin123", role: "Admin" },
  { id: 2, username: "moderator", password: "mod123", role: "Moderator" },
  { id: 3, username: "user", password: "user123", role: "User" },
];

// JWT secret key
const JWT_SECRET = process.env.JWT_SECRET || "mysecretkey";

// -----------------------------
// LOGIN ROUTE
// -----------------------------
app.post("/login", (req, res) => {
  const { username, password } = req.body;
  const user = users.find(
    (u) => u.username === username && u.password === password
  );

  if (!user) return res.status(401).json({ message: "Invalid credentials" });

  // Create JWT token with role
  const token = jwt.sign(
    { id: user.id, role: user.role },
    JWT_SECRET,
    { expiresIn: "1h" }
  );

  res.json({ token });
});

// -----------------------------
// AUTH MIDDLEWARE
// -----------------------------
const verifyToken = (req, res, next) => {
  const header = req.headers.authorization;
  if (!header || !header.startsWith("Bearer ")) {
    return res.status(403).json({ message: "No token provided" });
  }

  const token = header.split(" ")[1];
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded; // store user info from token
    next();
  } catch (err) {
    res.status(401).json({ message: "Invalid or expired token" });
  }
};

// -----------------------------
// ROLE CHECK MIDDLEWARE
// -----------------------------
const roleCheck = (...allowedRoles) => {
  return (req, res, next) => {
    if (!allowedRoles.includes(req.user.role)) {
      return res
        .status(403)
        .json({ message: "Access denied: insufficient permissions" });
    }
    next();
  };
};

// -----------------------------
// PROTECTED ROUTES
// -----------------------------
app.get(
  "/api/profile",
  verifyToken,
  roleCheck("User", "Moderator", "Admin"),
  (req, res) => {
    res.json({ message: `Welcome, ${req.user.role}! This is your profile.` });
  }
);

app.get(
  "/api/moderator",
  verifyToken,
  roleCheck("Moderator", "Admin"),
  (req, res) => {
    res.json({
      message: "Moderator route: Manage content and review posts.",
    });
  }
);

app.get("/api/admin", verifyToken, roleCheck("Admin"), (req, res) => {
  res.json({ message: "Admin Dashboard: Full access granted." });
});

// -----------------------------
// DEFAULT ROUTE
// -----------------------------
app.get("/", (req, res) => {
  res.send("✅ Role-Based Access Control API is running!");
});

// -----------------------------
// START SERVER
// -----------------------------
const PORT = process.env.PORT || 5000;
app.listen(PORT, () =>
  console.log(`Server running on http://localhost:${PORT}`)
);

// -----------------------------
// EXPORT for Vercel
// -----------------------------
export default app;
