const express = require("express");
const path = require("path");
const { open } = require("sqlite");
const sqlite3 = require("sqlite3");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const cors = require("cors");

const app = express();
app.use(express.json());
app.use(cors());

let db = null;
const dbPath = path.join(__dirname, "notes.db");

// Initialize DB and Server
const initializeDBAndServer = async () => {
  try {
    db = await open({
      filename: dbPath,
      driver: sqlite3.Database,
    });

    app.listen(3000, () => {
      console.log("Server running at http://localhost:3000/");
    });
  } catch (e) {
    console.log(`DB Error: ${e.message}`);
    process.exit(1);
  }
};

initializeDBAndServer();

// Middleware Authenticate Token
const authenticateToken = (request, response, next) => {
  let jwtToken;
  const authHeader = request.headers["authorization"];

  if (authHeader !== undefined) {
    jwtToken = authHeader.split(" ")[1];
  }

  if (jwtToken === undefined) {
    response.status(401);
    response.send("Invalid JWT Token");
  } else {
    jwt.verify(jwtToken, "MY_SECRET_KEY", (error, payload) => {
      if (error) {
        response.status(401);
        response.send("Invalid JWT Token");
      } else {
        request.userId = payload.userId;
        next();
      }
    });
  }
};

// API 1 — REGISTER
app.post("/register/", async (request, response) => {
  const { name, email, password } = request.body;

  const checkUserQuery = `SELECT * FROM users WHERE email = ?;`;
  const dbUser = await db.get(checkUserQuery, [email]);

  if (dbUser !== undefined) {
    response.status(400);
    response.send("User already exists");
  } else {
    if (password.length < 6) {
      response.status(400);
      response.send("Password is too short");
    } else {
      const hashedPassword = await bcrypt.hash(password, 10);
      const date = new Date().toISOString();

      const createUserQuery = `
        INSERT INTO users(name, email, passwordHash, createdAt)
        VALUES(?, ?, ?, ?);
      `;

      await db.run(createUserQuery, [name, email, hashedPassword, date]);

      response.send("User created successfully");
    }
  }
});

// API 2  LOGIN 
app.post("/login/", async (request, response) => {
  const { email, password } = request.body;

  const getUserQuery = `SELECT * FROM users WHERE email = ?;`;
  const user = await db.get(getUserQuery, [email]);

  if (user === undefined) {
    response.status(400);
    response.send("Invalid user");
  } else {
    const isPasswordMatched = await bcrypt.compare(password, user.passwordHash);

    if (!isPasswordMatched) {
      response.status(400);
      response.send("Invalid password");
    } else {
      const payload = { userId: user.id };

      const jwtToken = jwt.sign(payload, "MY_SECRET_KEY");

      response.send({ jwtToken, name: user.name });
    }
  }
});

// API 3 — GET USER PROFILE
app.get("/me/", authenticateToken, async (request, response) => {
  const getUserQuery = `
    SELECT id, name, email FROM users WHERE id = ?;
  `;
  const user = await db.get(getUserQuery, [request.userId]);

  response.send(user);
});

// API 4 — CREATE NOTE
app.post("/notes/", authenticateToken, async (request, response) => {
  const { title, description, category } = request.body;

  if (!title || !description || !category) {
    response.status(400);
    response.send("All fields required");
    return;
  }

  const createdAt = new Date().toISOString();

  const createNoteQuery = `
    INSERT INTO notes (userId, title, description, category, createdAt, updatedAt)
    VALUES (?, ?, ?, ?, ?, ?);
  `;

  const result = await db.run(createNoteQuery, [
    request.userId,
    title,
    description,
    category,
    createdAt,
    createdAt,
  ]);

  response.send({
    id: result.lastID,
    title,
    description,
    category,
    createdAt,
  });
});

// API 5 — GET ALL NOTES OF USER
app.get("/notes/", authenticateToken, async (request, response) => {
  const getNotesQuery = `
    SELECT * FROM notes 
    WHERE userId = ?
    ORDER BY id DESC;
  `;

  const notes = await db.all(getNotesQuery, [request.userId]);

  response.send(notes);
});

// API 6 — GET SINGLE NOTE
app.get("/notes/:noteId/", authenticateToken, async (request, response) => {
  const { noteId } = request.params;

  const getNoteQuery = `
    SELECT * FROM notes
    WHERE id = ? AND userId = ?;
  `;

  const note = await db.get(getNoteQuery, [noteId, request.userId]);

  if (note === undefined) {
    response.status(404);
    response.send("Note not found");
  } else {
    response.send(note);
  }
});

// API 7 — DELETE NOTE
app.delete('/notes/:noteId/', authenticateToken, async (request, response) => {
  const { noteId } = request.params;
  const { userId } = request;

  //1: Get note from DB
  const getNoteQuery = `SELECT * FROM notes WHERE id = ?;`;
  const note = await db.get(getNoteQuery, [noteId]);

  //2: Check if note exists
  if (note !== undefined) {
    const noteAuthor = note.userId;

    //3: Check ownership
    if (noteAuthor === userId) {
      const deleteNoteQuery = `DELETE FROM notes WHERE id = ?;`;
      await db.run(deleteNoteQuery, [noteId]);

      response.send("Note deleted successfully");
    } else {
      response.status(401);
      response.send("Invalid Request");
    }
  } else {
    response.status(401);
    response.send("Note doesn't exist");
  }
});


module.exports = app;
