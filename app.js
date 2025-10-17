const express = require('express')
const { open } = require('sqlite')
const path = require('path')
const sqlite3 = require('sqlite3')
const bcrypt = require('bcrypt')
const jwt = require('jsonwebtoken')

const app = express()
app.use(express.json())

let database = null
const DB_PATH = path.join(__dirname, 'twitterClone.db')
const JWT_SECRET = 'secret_key' // consider moving to env var in production

const initializeDBandServer = async () => {
  try {
    database = await open({
      filename: DB_PATH,
      driver: sqlite3.Database,
    })
    app.listen(3000, () => {
      console.log('Server is running on http://localhost:3000/')
    })
  } catch (error) {
    console.error(`Database error: ${error.message}`)
    process.exit(1)
  }
}

initializeDBandServer()

// Helper to build safe placeholders for IN (...) queries
const buildInClause = arr => {
  if (!arr || arr.length === 0) return { clause: '(NULL)', params: [] } // ensures no match
  const placeholders = arr.map(() => '?').join(',')
  return { clause: `(${placeholders})`, params: arr }
}

/* -----------------------
   API 1: Register user
   ----------------------- */
app.post('/register/', async (request, response) => {
  try {
    const { username, password, name, gender } = request.body

    const checkUserQuery = `SELECT username FROM user WHERE username = ?;`
    const dbUser = await database.get(checkUserQuery, [username])

    if (dbUser !== undefined) {
      response.status(400).send('User already exists')
      return
    }

    if (password.length < 6) {
      response.status(400).send('Password is too short')
      return
    }

    const hashedPassword = await bcrypt.hash(password, 10)
    const insertUserQuery = `
      INSERT INTO user (name, username, password, gender)
      VALUES (?, ?, ?, ?);
    `
    await database.run(insertUserQuery, [name, username, hashedPassword, gender])
    response.status(200).send('User created successfully')
  } catch (err) {
    console.error(err)
    response.status(500).send('Server error')
  }
})

/* -----------------------
   API 2: Login
   ----------------------- */
app.post('/login/', async (request, response) => {
  try {
    const { username, password } = request.body
    const getUserQuery = `SELECT * FROM user WHERE username = ?;`
    const dbUser = await database.get(getUserQuery, [username])

    if (!dbUser) {
      response.status(400).send('Invalid user')
      return
    }

    const passwordMatch = await bcrypt.compare(password, dbUser.password)
    if (!passwordMatch) {
      response.status(400).send('Invalid password')
      return
    }

    const payload = { username }
    const jwtToken = jwt.sign(payload, JWT_SECRET)
    response.send({ jwtToken })
  } catch (err) {
    console.error(err)
    response.status(500).send('Server error')
  }
})

/* -----------------------
   Auth middleware
   ----------------------- */
const authenticationToken = (request, response, next) => {
  const authHeader = request.headers['authorization']
  if (!authHeader) {
    response.status(401).send('Invalid JWT Token')
    return
  }
  const token = authHeader.split(' ')[1]
  if (!token) {
    response.status(401).send('Invalid JWT Token')
    return
  }

  jwt.verify(token, JWT_SECRET, (error, payload) => {
    if (error) {
      response.status(401).send('Invalid JWT Token')
      return
    }
    request.username = payload.username
    next()
  })
}

/* -----------------------
   API 3: User tweets feed (latest 4 tweets from people the user follows)
   ----------------------- */
app.get('/user/tweets/feed/', authenticationToken, async (request, response) => {
  try {
    const { username } = request
    const getUserIdQuery = `SELECT user_id FROM user WHERE username = ?;`
    const userRow = await database.get(getUserIdQuery, [username])
    if (!userRow) {
      response.status(401).send('Invalid user')
      return
    }
    const userId = userRow.user_id

    const getFollowingIdsQuery = `SELECT following_user_id FROM follower WHERE follower_user_id = ?;`
    const followingRows = await database.all(getFollowingIdsQuery, [userId])
    const followingIds = followingRows.map(r => r.following_user_id)

    const { clause, params } = buildInClause(followingIds)
    // if followingIds is empty, clause is (NULL) and query returns empty
    const getTweetQuery = `
      SELECT u.username, t.tweet, t.date_time AS dateTime
      FROM user u
      JOIN tweet t ON u.user_id = t.user_id
      WHERE u.user_id IN ${clause}
      ORDER BY t.date_time DESC
      LIMIT 4;
    `
    const rows = await database.all(getTweetQuery, params)
    response.send(rows)
  } catch (err) {
    console.error(err)
    response.status(500).send('Server error')
  }
})

/* -----------------------
   API 4: People the user is following (names)
   ----------------------- */
app.get('/user/following/', authenticationToken, async (request, response) => {
  try {
    const { username } = request
    const getUserIdQuery = `SELECT user_id FROM user WHERE username = ?;`
    const userRow = await database.get(getUserIdQuery, [username])
    if (!userRow) {
      response.status(401).send('Invalid user')
      return
    }
    const userId = userRow.user_id

    const getFollowingIdsQuery = `SELECT following_user_id FROM follower WHERE follower_user_id = ?;`
    const followingRows = await database.all(getFollowingIdsQuery, [userId])
    const followingIds = followingRows.map(r => r.following_user_id)

    const { clause, params } = buildInClause(followingIds)
    const getFollowersResultQuery = `SELECT name FROM user WHERE user_id IN ${clause};`
    const responseResult = await database.all(getFollowersResultQuery, params)
    response.send(responseResult)
  } catch (err) {
    console.error(err)
    response.status(500).send('Server error')
  }
})

/* -----------------------
   API 5: Followers of the user (names)
   ----------------------- */
app.get('/user/followers/', authenticationToken, async (request, response) => {
  try {
    const { username } = request
    const getUserIdQuery = `SELECT user_id FROM user WHERE username = ?;`
    const userRow = await database.get(getUserIdQuery, [username])
    if (!userRow) {
      response.status(401).send('Invalid user')
      return
    }
    const userId = userRow.user_id

    const getFollowerIdsQuery = `SELECT follower_user_id FROM follower WHERE following_user_id = ?;`
    const followerRows = await database.all(getFollowerIdsQuery, [userId])
    const followerIds = followerRows.map(r => r.follower_user_id)

    const { clause, params } = buildInClause(followerIds)
    const getFollowersNameQuery = `SELECT name FROM user WHERE user_id IN ${clause};`
    const getFollowersName = await database.all(getFollowersNameQuery, params)
    response.send(getFollowersName)
  } catch (err) {
    console.error(err)
    response.status(500).send('Server error')
  }
})

/* -----------------------
   API 6: Get a specific tweet (with likes & replies) — only if tweet belongs to someone user is following
   ----------------------- */
const api6Output = (tweetData, likesCount, replyCount) => {
  return {
    tweet: tweetData.tweet,
    likes: likesCount.likes,
    replies: replyCount.replies,
    dateTime: tweetData.date_time,
  }
}

app.get('/tweets/:tweetId/', authenticationToken, async (request, response) => {
  try {
    const { tweetId } = request.params
    const { username } = request
    const getUserIdQuery = `SELECT user_id FROM user WHERE username = ?;`
    const userRow = await database.get(getUserIdQuery, [username])
    if (!userRow) {
      response.status(401).send('Invalid user')
      return
    }
    const userId = userRow.user_id

    const getFollowingIdsQuery = `SELECT following_user_id FROM follower WHERE follower_user_id = ?;`
    const followingRows = await database.all(getFollowingIdsQuery, [userId])
    const followingIds = followingRows.map(r => r.following_user_id)

    const { clause, params } = buildInClause(followingIds)
    const getTweetIdsQuery = `SELECT tweet_id FROM tweet WHERE user_id IN ${clause};`
    const tweetIdRows = await database.all(getTweetIdsQuery, params)
    const followingTweetIds = tweetIdRows.map(r => r.tweet_id)

    if (!followingTweetIds.includes(parseInt(tweetId))) {
      response.status(401).send('Invalid Request')
      return
    }

    const likesCountQuery = `SELECT COUNT(user_id) AS likes FROM "like" WHERE tweet_id = ?;`
    const likesCount = await database.get(likesCountQuery, [tweetId])

    const repliesCountQuery = `SELECT COUNT(user_id) AS replies FROM reply WHERE tweet_id = ?;`
    const replyCount = await database.get(repliesCountQuery, [tweetId])

    const tweetQuery = `SELECT tweet, date_time FROM tweet WHERE tweet_id = ?;`
    const tweetData = await database.get(tweetQuery, [tweetId])

    response.send(api6Output(tweetData, likesCount, replyCount))
  } catch (err) {
    console.error(err)
    response.status(500).send('Server error')
  }
})

/* -----------------------
   API 7: Get list of usernames who liked a tweet (only if tweet by someone user follows)
   ----------------------- */
const convertLikedUserNameDBObjectToResponseObject = dbObject => {
  return { likes: dbObject }
}

app.get('/tweets/:tweetId/likes/', authenticationToken, async (request, response) => {
  try {
    const { tweetId } = request.params
    const { username } = request

    const getUserIdQuery = `SELECT user_id FROM user WHERE username = ?;`
    const userRow = await database.get(getUserIdQuery, [username])
    if (!userRow) {
      response.status(401).send('Invalid user')
      return
    }
    const userId = userRow.user_id

    const getFollowingIdsQuery = `SELECT following_user_id FROM follower WHERE follower_user_id = ?;`
    const followingRows = await database.all(getFollowingIdsQuery, [userId])
    const followingIds = followingRows.map(r => r.following_user_id)

    const { clause, params } = buildInClause(followingIds)
    const getTweetIdsQuery = `SELECT tweet_id FROM tweet WHERE user_id IN ${clause};`
    const tweetIdRows = await database.all(getTweetIdsQuery, params)
    const getTweetIds = tweetIdRows.map(r => r.tweet_id)

    if (!getTweetIds.includes(parseInt(tweetId))) {
      response.status(401).send('Invalid Request')
      return
    }

    const getLikedUsersNameQuery = `
      SELECT u.username AS likes
      FROM user u
      JOIN "like" l ON u.user_id = l.user_id
      WHERE l.tweet_id = ?;
    `
    const likedUsers = await database.all(getLikedUsersNameQuery, [tweetId])
    const likedUsernames = likedUsers.map(u => u.likes)
    response.send(convertLikedUserNameDBObjectToResponseObject(likedUsernames))
  } catch (err) {
    console.error(err)
    response.status(500).send('Server error')
  }
})

/* -----------------------
   API 8: Get replies for a tweet (only if tweet by someone user follows)
   ----------------------- */
const convertUserNameRepliedDBObjectToResponseObject = dbObject => {
  return { replies: dbObject }
}

app.get('/tweets/:tweetId/replies/', authenticationToken, async (request, response) => {
  try {
    const { tweetId } = request.params
    const { username } = request

    const getUserIdQuery = `SELECT user_id FROM user WHERE username = ?;`
    const userRow = await database.get(getUserIdQuery, [username])
    if (!userRow) {
      response.status(401).send('Invalid user')
      return
    }
    const userId = userRow.user_id

    const getFollowingIdsQuery = `SELECT following_user_id FROM follower WHERE follower_user_id = ?;`
    const followingRows = await database.all(getFollowingIdsQuery, [userId])
    const followingIds = followingRows.map(r => r.following_user_id)

    const { clause, params } = buildInClause(followingIds)
    const getTweetIdsQuery = `SELECT tweet_id FROM tweet WHERE user_id IN ${clause};`
    const tweetIdRows = await database.all(getTweetIdsQuery, params)
    const getTweetIds = tweetIdRows.map(r => r.tweet_id)

    if (!getTweetIds.includes(parseInt(tweetId))) {
      response.status(401).send('Invalid Request')
      return
    }

    const getUsernameReplyTweetsQuery = `
      SELECT u.name, r.reply
      FROM user u
      JOIN reply r ON u.user_id = r.user_id
      WHERE r.tweet_id = ?;
    `
    const replies = await database.all(getUsernameReplyTweetsQuery, [tweetId])
    response.send(convertUserNameRepliedDBObjectToResponseObject(replies))
  } catch (err) {
    console.error(err)
    response.status(500).send('Server error')
  }
})

/* -----------------------
   API 9: Get tweets of the authenticated user (with likes & replies counts)
   ----------------------- */
app.get('/user/tweets/', authenticationToken, async (request, response) => {
  try {
    const { username } = request
    const getUserIdQuery = `SELECT user_id FROM user WHERE username = ?;`
    const userRow = await database.get(getUserIdQuery, [username])
    if (!userRow) {
      response.status(401).send('Invalid user')
      return
    }
    const user_id = userRow.user_id

    const getTweetsQuery = `
      SELECT
        T.tweet,
        COUNT(DISTINCT L.like_id) AS likes,
        COUNT(DISTINCT R.reply_id) AS replies,
        T.date_time AS dateTime
      FROM tweet T
      LEFT JOIN "like" L ON T.tweet_id = L.tweet_id
      LEFT JOIN reply R ON T.tweet_id = R.tweet_id
      WHERE T.user_id = ?
      GROUP BY T.tweet_id;
    `
    const userTweets = await database.all(getTweetsQuery, [user_id])
    response.send(userTweets)
  } catch (err) {
    console.error(err)
    response.status(500).send('Server error')
  }
})

/* -----------------------
   API 10: Create a tweet
   ----------------------- */
app.post('/user/tweets/', authenticationToken, async (request, response) => {
  try {
    const { username } = request
    const getUserIdQuery = `SELECT user_id FROM user WHERE username = ?;`
    const userRow = await database.get(getUserIdQuery, [username])
    if (!userRow) {
      response.status(401).send('Invalid user')
      return
    }
    const userId = userRow.user_id

    const { tweet } = request.body
    // format date_time as "YYYY-MM-DD HH:MM:SS"
    const currentDate = new Date().toISOString().replace('T', ' ').split('.')[0]

    const postRequestQuery = `
      INSERT INTO tweet (tweet, user_id, date_time)
      VALUES (?, ?, ?);
    `
    await database.run(postRequestQuery, [tweet, userId, currentDate])
    response.status(201).send('Created a Tweet')
  } catch (err) {
    console.error(err)
    response.status(500).send('Server error')
  }
})

/* -----------------------
   API 11: Delete a tweet (only if it belongs to the authenticated user)
   ----------------------- */
app.delete('/tweets/:tweetId/', authenticationToken, async (request, response) => {
  try {
    const { tweetId } = request.params
    const { username } = request

    const getUserIdQuery = `SELECT user_id FROM user WHERE username = ?;`
    const userRow = await database.get(getUserIdQuery, [username])
    if (!userRow) {
      response.status(401).send('Invalid user')
      return
    }
    const userId = userRow.user_id

    const getUserTweetsListQuery = `SELECT tweet_id FROM tweet WHERE user_id = ?;`
    const tweetRows = await database.all(getUserTweetsListQuery, [userId])
    const userTweetIds = tweetRows.map(r => r.tweet_id)

    if (!userTweetIds.includes(parseInt(tweetId))) {
      response.status(401).send('Invalid Request')
      return
    }

    const deleteTweetQuery = `DELETE FROM tweet WHERE tweet_id = ?;`
    await database.run(deleteTweetQuery, [tweetId])
    response.send('Tweet Removed')
  } catch (err) {
    console.error(err)
    response.status(500).send('Server error')
  }
})

module.exports = app