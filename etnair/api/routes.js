const express = require("express");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const { requireAuth } = require("./auth");
const { Pool } = require("pg");

const pool = new Pool({
  host: process.env.DB_HOST || "localhost",
  port: process.env.DB_PORT || 5432,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
});

const router = express.Router();

const isInt = (v) => Number.isInteger(Number(v)) && Number(v) > 0;
const serverError = (res, err) => {
  console.error(err);
  res.status(500).json({ error: "Erreur serveur" });
};

const USER_COLS = `id_user, nom_utilisateur, prenom, mail_utilisateur,
  numero_de_telephone_utilisateur, type_utilisateur`;

// POST /auth/register
router.post("/auth/register", async (req, res) => {
  const {
    nom_utilisateur, prenom, mail_utilisateur, mot_de_passe,
    numero_de_telephone_utilisateur, type_utilisateur,
  } = req.body;

  if (!nom_utilisateur || !mail_utilisateur || !mot_de_passe) {
    return res.status(400).json({
      error: "nom_utilisateur, mail_utilisateur et mot_de_passe sont requis",
    });
  }
  if (!/^\S+@\S+\.\S+$/.test(mail_utilisateur)) {
    return res.status(400).json({ error: "mail_utilisateur invalide" });
  }
  if (mot_de_passe.length < 8) {
    return res.status(400).json({ error: "mot de passe trop court (8 min.)" });
  }

  try {
    const exists = await pool.query(
      "SELECT 1 FROM utilisateur WHERE mail_utilisateur = $1",
      [mail_utilisateur]
    );
    if (exists.rows.length > 0) {
      return res.status(409).json({ error: "Cet email est déjà utilisé" });
    }

    const hash = await bcrypt.hash(mot_de_passe, 10);
    const { rows } = await pool.query(
      `INSERT INTO utilisateur
         (nom_utilisateur, prenom, mail_utilisateur, mot_de_passe,
          numero_de_telephone_utilisateur, type_utilisateur)
       VALUES ($1, $2, $3, $4, $5, $6)
       RETURNING ${USER_COLS}`,
      [nom_utilisateur, prenom ?? null, mail_utilisateur, hash,
       numero_de_telephone_utilisateur ?? null, type_utilisateur ?? null]
    );
    res.status(201).json(rows[0]);
  } catch (err) {
    if (err.code === "22001") {
      return res.status(400).json({ error: "Une valeur est trop longue" });
    }
    serverError(res, err);
  }
});

// POST /auth/login
router.post("/auth/login", async (req, res) => {
  const { mail_utilisateur, mot_de_passe } = req.body;
  if (!mail_utilisateur || !mot_de_passe) {
    return res.status(400).json({ error: "mail_utilisateur et mot_de_passe requis" });
  }

  try {
    const { rows } = await pool.query(
      `SELECT id_user, mot_de_passe, type_utilisateur
       FROM utilisateur WHERE mail_utilisateur = $1`,
      [mail_utilisateur]
    );
    const user = rows[0];
    // Même message si le mail ou le mot de passe est faux
    const ok = user && (await bcrypt.compare(mot_de_passe, user.mot_de_passe));
    if (!ok) {
      return res.status(401).json({ error: "Identifiants invalides" });
    }

    const token = jwt.sign(
      { id_user: user.id_user, type_utilisateur: user.type_utilisateur },
      process.env.JWT_SECRET,
      { expiresIn: "1h" }
    );
    res.json({ token });
  } catch (err) {
    serverError(res, err);
  }
});

// GET /utilisateurs
router.get("/utilisateurs", async (_req, res) => {
  try {
    const { rows } = await pool.query(
      `SELECT ${USER_COLS} FROM utilisateur ORDER BY id_user`
    );
    res.json(rows);
  } catch (err) {
    serverError(res, err);
  }
});

// POST /annonces
router.post("/annonces", requireAuth, async (req, res) => {
  const {
    nom_annonce,
    type_annonce,
    description_annonce,
    utilitaire_annonce,
    prix_range,
    dates_disponibilites,
    note_moyenne,
    id_localisation,
    localisation,
  } = req.body;
  const id_user = req.user.id_user;

  if (!nom_annonce) {
    return res.status(400).json({ error: "nom_annonce est requis" });
  }
  if (!isInt(id_localisation) && !localisation) {
    return res.status(400).json({
      error: "id_localisation ou un objet localisation {adresse, ville, pays} est requis",
    });
  }

  const client = await pool.connect();
  try {
    await client.query("BEGIN");

    let locId = id_localisation;
    if (!isInt(locId)) {
      const loc = await client.query(
        `INSERT INTO localisation (adresse, ville, pays)
         VALUES ($1, $2, $3) RETURNING id_localisation`,
        [localisation.adresse ?? null, localisation.ville ?? null, localisation.pays ?? null]
      );
      locId = loc.rows[0].id_localisation;
    }

    const { rows } = await client.query(
      `INSERT INTO annonce
         (nom_annonce, type_annonce, description_annonce, utilitaire_annonce,
          prix_range, dates_disponibilites, note_moyenne, id_localisation, id_user)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
       RETURNING *`,
      [
        nom_annonce,
        type_annonce ?? null,
        description_annonce ?? null,
        utilitaire_annonce ?? null,
        prix_range ?? null,
        dates_disponibilites ?? null,
        note_moyenne ?? null,
        locId,
        id_user,
      ]
    );

    await client.query("COMMIT");
    res.status(201).json(rows[0]);
  } catch (err) {
    await client.query("ROLLBACK");
    if (err.code === "23503") {
      return res.status(404).json({ error: "Utilisateur ou localisation introuvable" });
    }
    if (["23514", "23502", "22001", "22003", "22007", "22P02"].includes(err.code)) {
      return res.status(400).json({ error: "Données invalides" });
    }
    serverError(res, err);
  } finally {
    client.release();
  }
});

// GET /annonces
router.get("/annonces", async (_req, res) => {
  try {
    const { rows } = await pool.query("SELECT * FROM annonce ORDER BY id_annonce");
    res.json(rows);
  } catch (err) {
    serverError(res, err);
  }
});

// GET /annonces/:id 
router.get("/annonces/:id", async (req, res) => {
  if (!isInt(req.params.id)) {
    return res.status(400).json({ error: "id invalide" });
  }
  try {
    const { rows } = await pool.query(
      `SELECT a.*,
              l.adresse, l.ville, l.pays,
              u.nom_utilisateur, u.prenom
       FROM annonce a
       JOIN localisation l ON l.id_localisation = a.id_localisation
       JOIN utilisateur  u ON u.id_user = a.id_user
       WHERE a.id_annonce = $1`,
      [req.params.id]
    );
    if (rows.length === 0) {
      return res.status(404).json({ error: "Annonce introuvable" });
    }
    res.json(rows[0]);
  } catch (err) {
    serverError(res, err);
  }
});

module.exports = router;