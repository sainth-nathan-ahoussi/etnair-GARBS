const express = require("express");
const { Pool } = require("pg");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const { body, param, validationResult } = require("express-validator");
const { requireAuth } = require("./auth");
require("dotenv").config({
  path: require("path").resolve(__dirname, "../db/.env"),
});

console.log({
  envPath: require("path").resolve(__dirname, "../db/.env"),
  databaseUrlLoaded: Boolean(process.env.DATABASE_URL),
  dbHost: process.env.DB_HOST,
  dbUserLoaded: Boolean(process.env.DB_USER),
  dbName: process.env.DB_NAME,
  dbPasswordType: typeof process.env.DB_PASSWORD,
});


const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
});


const router = express.Router();

const serverError = (res, err) => {
  console.error(err);
  return res.status(500).json({ error: "Erreur serveur" });
};

const USER_COLS = `id_user, nom_utilisateur, prenom, mail_utilisateur,
  numero_de_telephone_utilisateur, type_utilisateur`;

function checkValidation(req, res, next) {
  const errors = validationResult(req);

  if (!errors.isEmpty()) {
    return res.status(400).json({ errors: errors.array() });
  }

  next();
}

function isInt(value) {
  return Number.isInteger(Number(value)) && Number(value) > 0;
}

/**
 * @swagger
 * components:
 *   securitySchemes:
 *     bearerAuth:
 *       type: http
 *       scheme: bearer
 *       bearerFormat: JWT
 */

/**
 * @swagger
 * /auth/register:
 *   post:
 *     summary: Créer un compte utilisateur
 *     tags: [Auth]
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required: [nom_utilisateur, mail_utilisateur, mot_de_passe]
 *             properties:
 *               nom_utilisateur: { type: string }
 *               prenom: { type: string }
 *               mail_utilisateur: { type: string, format: email }
 *               mot_de_passe: { type: string, minLength: 8 }
 *               numero_de_telephone_utilisateur: { type: string }
 *               type_utilisateur: { type: string, example: hote }
 *     responses:
 *       201:
 *         description: Utilisateur créé, sans le mot de passe
 *       400:
 *         description: Données invalides
 *       409:
 *         description: Email déjà utilisé
 */
router.post(
  "/auth/register",
  [
    body("nom_utilisateur")
      .isString()
      .trim()
      .notEmpty()
      .withMessage("nom_utilisateur est requis"),

    body("mail_utilisateur")
      .isEmail()
      .withMessage("mail_utilisateur invalide"),

    body("mot_de_passe")
      .isString()
      .isLength({ min: 8 })
      .withMessage("Le mot de passe doit contenir au moins 8 caractères"),

    body("prenom")
      .optional()
      .isString()
      .withMessage("prenom doit être du texte"),

    body("numero_de_telephone_utilisateur")
      .optional()
      .isString()
      .withMessage("Le numéro de téléphone doit être du texte"),

    body("type_utilisateur")
      .optional()
      .isString()
      .withMessage("type_utilisateur doit être du texte"),

    checkValidation,
  ],
  async (req, res) => {
    const {
      nom_utilisateur,
      prenom,
      mail_utilisateur,
      mot_de_passe,
      numero_de_telephone_utilisateur,
      type_utilisateur,
    } = req.body;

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
        [
          nom_utilisateur,
          prenom ?? null,
          mail_utilisateur,
          hash,
          numero_de_telephone_utilisateur ?? null,
          type_utilisateur ?? null,
        ]
      );

      return res.status(201).json(rows[0]);
    } catch (err) {
      if (err.code === "22001") {
        return res.status(400).json({ error: "Une valeur est trop longue" });
      }

      return serverError(res, err);
    }
  }
);

/**
 * @swagger
 * /auth/login:
 *   post:
 *     summary: Se connecter et obtenir un JWT
 *     tags: [Auth]
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required: [mail_utilisateur, mot_de_passe]
 *             properties:
 *               mail_utilisateur: { type: string, format: email }
 *               mot_de_passe: { type: string }
 *     responses:
 *       200:
 *         description: Connexion réussie
 *       400:
 *         description: Données invalides
 *       401:
 *         description: Identifiants invalides
 */
router.post(
  "/auth/login",
  [
    body("mail_utilisateur")
      .isEmail()
      .withMessage("mail_utilisateur invalide"),

    body("mot_de_passe")
      .isString()
      .notEmpty()
      .withMessage("mot_de_passe est requis"),

    checkValidation,
  ],
  async (req, res) => {
    const { mail_utilisateur, mot_de_passe } = req.body;

    try {
      const { rows } = await pool.query(
        `SELECT id_user, mot_de_passe, type_utilisateur
         FROM utilisateur
         WHERE mail_utilisateur = $1`,
        [mail_utilisateur]
      );

      const user = rows[0];
      const ok =
        user && (await bcrypt.compare(mot_de_passe, user.mot_de_passe));

      if (!ok) {
        return res.status(401).json({ error: "Email ou mot de passe incorrect" });
      }

      const token = jwt.sign(
        {
          id_user: user.id_user,
          type_utilisateur: user.type_utilisateur,
        },
        process.env.JWT_SECRET,
        { expiresIn: "1h" }
      );

      return res.json({ token });
    } catch (err) {
      return serverError(res, err);
    }
  }
);

/**
 * @swagger
 * /utilisateurs:
 *   get:
 *     summary: Lister tous les utilisateurs
 *     tags: [Utilisateurs]
 *     responses:
 *       200:
 *         description: Liste des utilisateurs, sans mot de passe
 */
router.get("/utilisateurs", async (_req, res) => {
  try {
    const { rows } = await pool.query(
      `SELECT ${USER_COLS}
       FROM utilisateur
       ORDER BY id_user`
    );

    return res.json(rows);
  } catch (err) {
    return serverError(res, err);
  }
});

/**
 * @swagger
 * /utilisateurs/{id}:
 *   put:
 *     summary: Mettre à jour son propre compte utilisateur
 *     tags: [Utilisateurs]
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: path
 *         name: id
 *         required: true
 *         schema:
 *           type: integer
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             properties:
 *               nom_utilisateur: { type: string }
 *               prenom: { type: string }
 *               mail_utilisateur: { type: string, format: email }
 *               numero_de_telephone_utilisateur: { type: string }
 *     responses:
 *       200:
 *         description: Utilisateur mis à jour
 *       400:
 *         description: ID ou données invalides
 *       401:
 *         description: Authentification requise
 *       403:
 *         description: Modification du compte d’un autre utilisateur interdite
 *       404:
 *         description: Utilisateur introuvable
 *       409:
 *         description: Email déjà utilisé
 */
router.put(
  "/utilisateurs/:id",
  requireAuth,
  [
    param("id").isInt({ min: 1 }).withMessage("id invalide"),

    body("nom_utilisateur")
      .optional()
      .isString()
      .withMessage("nom_utilisateur doit être du texte"),

    body("prenom")
      .optional()
      .isString()
      .withMessage("prenom doit être du texte"),

    body("mail_utilisateur")
      .optional()
      .isEmail()
      .withMessage("mail_utilisateur invalide"),

    body("numero_de_telephone_utilisateur")
      .optional()
      .isString()
      .withMessage("Le numéro de téléphone doit être du texte"),

    checkValidation,
  ],
  async (req, res) => {
    const { id } = req.params;

    if (Number(id) !== Number(req.user.id_user)) {
      return res.status(403).json({ error: "Action non autorisée" });
    }

    const allowedFields = [
      "nom_utilisateur",
      "prenom",
      "mail_utilisateur",
      "numero_de_telephone_utilisateur",
    ];

    const fields = allowedFields.filter((field) =>
      Object.prototype.hasOwnProperty.call(req.body, field)
    );

    if (fields.length === 0) {
      return res.status(400).json({ error: "Aucun champ à modifier" });
    }

    const values = fields.map((field) => req.body[field] ?? null);
    const assignments = fields.map(
      (field, index) => `${field} = $${index + 1}`
    );

    try {
      const { rows } = await pool.query(
        `UPDATE utilisateur
         SET ${assignments.join(", ")}
         WHERE id_user = $${fields.length + 1}
         RETURNING ${USER_COLS}`,
        [...values, id]
      );

      if (rows.length === 0) {
        return res.status(404).json({ error: "Utilisateur introuvable" });
      }

      return res.json(rows[0]);
    } catch (err) {
      if (err.code === "23505") {
        return res.status(409).json({ error: "Cet email est déjà utilisé" });
      }

      if (["22001", "22P02"].includes(err.code)) {
        return res.status(400).json({ error: "Données invalides" });
      }

      return serverError(res, err);
    }
  }
);

/**
 * @swagger
 * /utilisateurs/{id}:
 *   delete:
 *     summary: Supprimer son propre compte utilisateur
 *     tags: [Utilisateurs]
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: path
 *         name: id
 *         required: true
 *         schema:
 *           type: integer
 *     responses:
 *       204:
 *         description: Utilisateur supprimé
 *       400:
 *         description: ID invalide
 *       401:
 *         description: Authentification requise
 *       403:
 *         description: Suppression du compte d’un autre utilisateur interdite
 *       404:
 *         description: Utilisateur introuvable
 *       409:
 *         description: Des données liées empêchent la suppression
 */
router.delete(
  "/utilisateurs/:id",
  requireAuth,
  [param("id").isInt({ min: 1 }).withMessage("id invalide"), checkValidation],
  async (req, res) => {
    const { id } = req.params;

    if (Number(id) !== Number(req.user.id_user)) {
      return res.status(403).json({ error: "Action non autorisée" });
    }

    try {
      const result = await pool.query(
        "DELETE FROM utilisateur WHERE id_user = $1",
        [id]
      );

      if (result.rowCount === 0) {
        return res.status(404).json({ error: "Utilisateur introuvable" });
      }

      return res.status(204).end();
    } catch (err) {
      if (err.code === "23503") {
        return res.status(409).json({
          error: "Des données liées empêchent la suppression de cet utilisateur",
        });
      }

      return serverError(res, err);
    }
  }
);

/**
 * @swagger
 * /annonces:
 *   post:
 *     summary: Créer une annonce
 *     description: JWT requis. L'utilisateur est déterminé par le jeton.
 *     tags: [Annonces]
 *     security:
 *       - bearerAuth: []
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required: [nom_annonce]
 *             properties:
 *               nom_annonce: { type: string }
 *               type_annonce: { type: string }
 *               description_annonce: { type: string }
 *               utilitaire_annonce: { type: string }
 *               prix_range: { type: number }
 *               dates_disponibilites: { type: string, format: date }
 *               note_moyenne: { type: number, minimum: 1, maximum: 5 }
 *               id_localisation: { type: integer }
 *               localisation:
 *                 type: object
 *                 properties:
 *                   adresse: { type: string }
 *                   ville: { type: string }
 *                   pays: { type: string }
 *     responses:
 *       201:
 *         description: Annonce créée
 *       400:
 *         description: Données invalides
 *       401:
 *         description: Token manquant, invalide ou expiré
 *       404:
 *         description: Utilisateur ou localisation introuvable
 */
router.post(
  "/annonces",
  requireAuth,
  [
    body("nom_annonce")
      .isString()
      .trim()
      .notEmpty()
      .withMessage("nom_annonce est requis"),

    body("type_annonce")
      .optional()
      .isString()
      .withMessage("type_annonce doit être du texte"),

    body("description_annonce")
      .optional()
      .isString()
      .withMessage("description_annonce doit être du texte"),

    body("utilitaire_annonce")
      .optional()
      .isString()
      .withMessage("utilitaire_annonce doit être du texte"),

    body("prix_range")
      .optional()
      .isFloat({ min: 0 })
      .withMessage("prix_range doit être un nombre positif"),

    body("dates_disponibilites")
      .optional()
      .isISO8601({ strict: true })
      .withMessage("dates_disponibilites doit être une date valide"),

    body("note_moyenne")
      .optional()
      .isFloat({ min: 1, max: 5 })
      .withMessage("note_moyenne doit être entre 1 et 5"),

    body("id_localisation")
      .optional()
      .isInt({ min: 1 })
      .withMessage("id_localisation doit être un entier positif"),

    body("localisation")
      .optional()
      .isObject()
      .withMessage("localisation doit être un objet"),

    body("localisation.adresse").optional().isString(),
    body("localisation.ville").optional().isString(),
    body("localisation.pays").optional().isString(),

    checkValidation,
  ],
  async (req, res) => {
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

    if (!isInt(id_localisation) && !localisation) {
      return res.status(400).json({
        error:
          "id_localisation ou un objet localisation {adresse, ville, pays} est requis",
      });
    }

    const client = await pool.connect();

    try {
      await client.query("BEGIN");

      let locId = id_localisation;

      if (!isInt(locId)) {
        const loc = await client.query(
          `INSERT INTO localisation (adresse, ville, pays)
           VALUES ($1, $2, $3)
           RETURNING id_localisation`,
          [
            localisation.adresse ?? null,
            localisation.ville ?? null,
            localisation.pays ?? null,
          ]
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
      return res.status(201).json(rows[0]);
    } catch (err) {
      await client.query("ROLLBACK");

      if (err.code === "23503") {
        return res.status(404).json({
          error: "Utilisateur ou localisation introuvable",
        });
      }

      if (
        ["23514", "23502", "22001", "22003", "22007", "22P02"].includes(
          err.code
        )
      ) {
        return res.status(400).json({ error: "Données invalides" });
      }

      return serverError(res, err);
    } finally {
      client.release();
    }
  }
);

/**
 * @swagger
 * /annonces:
 *   get:
 *     summary: Lister toutes les annonces
 *     tags: [Annonces]
 *     responses:
 *       200:
 *         description: Liste des annonces
 */
router.get("/annonces", async (_req, res) => {
  try {
    const { rows } = await pool.query(
      "SELECT * FROM annonce ORDER BY id_annonce"
    );

    return res.json(rows);
  } catch (err) {
    return serverError(res, err);
  }
});

/**
 * @swagger
 * /annonces/{id}:
 *   get:
 *     summary: Obtenir le détail d'une annonce
 *     tags: [Annonces]
 *     parameters:
 *       - in: path
 *         name: id
 *         required: true
 *         schema:
 *           type: integer
 *     responses:
 *       200:
 *         description: Détails de l'annonce
 *       400:
 *         description: ID invalide
 *       404:
 *         description: Annonce introuvable
 */
router.get(
  "/annonces/:id",
  [param("id").isInt({ min: 1 }).withMessage("id invalide"), checkValidation],
  async (req, res) => {
    try {
      const { rows } = await pool.query(
        `SELECT a.*,
                l.adresse, l.ville, l.pays,
                u.nom_utilisateur, u.prenom
         FROM annonce a
         JOIN localisation l ON l.id_localisation = a.id_localisation
         JOIN utilisateur u ON u.id_user = a.id_user
         WHERE a.id_annonce = $1`,
        [req.params.id]
      );

      if (rows.length === 0) {
        return res.status(404).json({ error: "Annonce introuvable" });
      }

      return res.json(rows[0]);
    } catch (err) {
      return serverError(res, err);
    }
  }
);

/**
 * @swagger
 * /annonces/{id}:
 *   put:
 *     summary: Modifier une de ses annonces
 *     tags: [Annonces]
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: path
 *         name: id
 *         required: true
 *         schema:
 *           type: integer
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             properties:
 *               nom_annonce: { type: string }
 *               type_annonce: { type: string }
 *               description_annonce: { type: string }
 *               utilitaire_annonce: { type: string }
 *               prix_range: { type: number }
 *               dates_disponibilites: { type: string, format: date }
 *               id_localisation: { type: integer }
 *     responses:
 *       200:
 *         description: Annonce modifiée
 *       400:
 *         description: ID ou données invalides
 *       401:
 *         description: Authentification requise
 *       404:
 *         description: Annonce introuvable
 */
router.put(
  "/annonces/:id",
  requireAuth,
  [
    param("id").isInt({ min: 1 }).withMessage("id invalide"),

    body("nom_annonce")
      .optional()
      .isString()
      .withMessage("nom_annonce doit être du texte"),

    body("type_annonce")
      .optional()
      .isString()
      .withMessage("type_annonce doit être du texte"),

    body("description_annonce")
      .optional()
      .isString()
      .withMessage("description_annonce doit être du texte"),

    body("utilitaire_annonce")
      .optional()
      .isString()
      .withMessage("utilitaire_annonce doit être du texte"),

    body("prix_range")
      .optional()
      .isFloat({ min: 0 })
      .withMessage("prix_range doit être un nombre positif"),

    body("dates_disponibilites")
      .optional()
      .isISO8601({ strict: true })
      .withMessage("dates_disponibilites doit être une date valide"),

    body("id_localisation")
      .optional()
      .isInt({ min: 1 })
      .withMessage("id_localisation doit être un entier positif"),

    checkValidation,
  ],
  async (req, res) => {
    const { id } = req.params;

    const allowedFields = [
      "nom_annonce",
      "type_annonce",
      "description_annonce",
      "utilitaire_annonce",
      "prix_range",
      "dates_disponibilites",
      "id_localisation",
    ];

    const fields = allowedFields.filter((field) =>
      Object.prototype.hasOwnProperty.call(req.body, field)
    );

    if (fields.length === 0) {
      return res.status(400).json({ error: "Aucun champ à modifier" });
    }

    const values = fields.map((field) => req.body[field] ?? null);
    const assignments = fields.map(
      (field, index) => `${field} = $${index + 1}`
    );

    try {
      const { rows } = await pool.query(
        `UPDATE annonce
         SET ${assignments.join(", ")}
         WHERE id_annonce = $${fields.length + 1}
           AND id_user = $${fields.length + 2}
         RETURNING *`,
        [...values, id, req.user.id_user]
      );

      if (rows.length === 0) {
        return res.status(404).json({ error: "Annonce introuvable" });
      }

      return res.json(rows[0]);
    } catch (err) {
      if (
        ["23503", "23514", "22001", "22003", "22007", "22P02"].includes(
          err.code
        )
      ) {
        return res.status(400).json({ error: "Données invalides" });
      }

      return serverError(res, err);
    }
  }
);

/**
 * @swagger
 * /annonces/{id}:
 *   delete:
 *     summary: Supprimer une de ses annonces
 *     tags: [Annonces]
 *     security:
 *       - bearerAuth: []
 *     parameters:
 *       - in: path
 *         name: id
 *         required: true
 *         schema:
 *           type: integer
 *     responses:
 *       204:
 *         description: Annonce supprimée
 *       400:
 *         description: ID invalide
 *       401:
 *         description: Authentification requise
 *       404:
 *         description: Annonce introuvable
 */
router.delete(
  "/annonces/:id",
  requireAuth,
  [param("id").isInt({ min: 1 }).withMessage("id invalide"), checkValidation],
  async (req, res) => {
    const { id } = req.params;

    try {
      const result = await pool.query(
        `DELETE FROM annonce
         WHERE id_annonce = $1
           AND id_user = $2`,
        [id, req.user.id_user]
      );

      if (result.rowCount === 0) {
        return res.status(404).json({ error: "Annonce introuvable" });
      }

      return res.status(204).end();
    } catch (err) {
      if (err.code === "23503") {
        return res.status(409).json({
          error: "Des données liées empêchent la suppression de cette annonce",
        });
      }

      return serverError(res, err);
    }
  }
);

module.exports = router;