/*
 * Signs and verifies ML-DSA JWS and JWT (RFC 9964) with the jose library (https://github.com/panva/jose),
 * so they can be exchanged with jose-swift.
 *
 * Run by NodeJoseInteropTests, or by hand after `npm ci`:
 *
 *   node interop.mjs check                    Exits with status 2 when this Node.js has no ML-DSA.
 *   node interop.mjs sign <file> <count>      Writes <count> vectors signed by jose.
 *   node interop.mjs verify <file>            Verifies every vector in the file with jose.
 *
 * The vectors file is a JSON array, where even vectors are ML-DSA-65 and odd ones ML-DSA-87:
 *
 *   algorithm     ML-DSA-65 or ML-DSA-87
 *   publicJwk     AKP public key, its "kid" is its JWK thumbprint
 *   privateJwk    the same key with "priv", the 32 byte seed
 *   payload       text signed in the JWS
 *   jws           JWS compact serialization, with the "alg" and "kid" of the key
 *   sub           the "sub" claim the JWT has to carry
 *   jwt           JWT signed the same way, with "typ" JWT and the claims iss, sub, aud, iat and exp
 *   expiredJwt    only when jose signs: a JWT with a valid signature that expired an hour ago
 *
 * `verify` exits with status 1 when a vector does not verify.
 */
import * as jose from 'jose'
import fs from 'node:fs'

const ALGORITHMS = ['ML-DSA-65', 'ML-DSA-87']
const JOSE_SWIFT = 'jose-swift'
const NODE_JOSE = 'node-jose'

const [command, file, count] = process.argv.slice(2)

if (command === 'check') {
  try {
    for (const algorithm of ALGORITHMS) await jose.generateKeyPair(algorithm)
  } catch (error) {
    console.log(`Node.js ${process.version} cannot use ML-DSA: ${error.message}`)
    process.exit(2)
  }
} else if (command === 'sign' && file && count) {
  await sign(file, Number(count))
} else if (command === 'verify' && file) {
  process.exit((await verify(file)) ? 0 : 1)
} else {
  console.log('usage: node interop.mjs check | sign <file> <count> | verify <file>')
  process.exit(64)
}

async function sign(path, total) {
  const now = Math.floor(Date.now() / 1000)
  const vectors = []
  for (let index = 0; index < total; index++) {
    const algorithm = ALGORITHMS[index % 2]
    const { publicKey, privateKey } = await jose.generateKeyPair(algorithm, { extractable: true })
    const publicJwk = { ...(await jose.exportJWK(publicKey)), alg: algorithm }
    publicJwk.kid = await jose.calculateJwkThumbprint(publicJwk)
    const privateJwk = { ...(await jose.exportJWK(privateKey)), alg: algorithm, kid: publicJwk.kid }

    const payload = `node jose payload ${index}`
    const sub = `node jose subject ${index} ${crypto.randomUUID()}`
    const header = { alg: algorithm, kid: publicJwk.kid }
    const jwt = (issuedAt, expiration) => new jose.SignJWT({})
      .setProtectedHeader({ ...header, typ: 'JWT' })
      .setIssuer(NODE_JOSE).setSubject(sub).setAudience(JOSE_SWIFT)
      .setIssuedAt(issuedAt).setExpirationTime(expiration)
      .sign(privateKey)

    vectors.push({
      algorithm,
      publicJwk,
      privateJwk,
      payload,
      jws: await new jose.CompactSign(new TextEncoder().encode(payload)).setProtectedHeader(header).sign(privateKey),
      sub,
      jwt: await jwt(now, now + 3600),
      expiredJwt: await jwt(now - 7200, now - 3600)
    })
  }
  fs.writeFileSync(path, JSON.stringify(vectors))
  console.log(`jose signed ${total} ML-DSA JWS and JWT`)
}

async function verify(path) {
  const vectors = JSON.parse(fs.readFileSync(path, 'utf8'))
  const results = new Map()
  const record = async (name, check) => {
    const result = results.get(name) ?? { passed: 0, failures: [] }
    results.set(name, result)
    try {
      if ((await check()) === false) throw new Error('check returned false')
      result.passed++
    } catch (error) {
      result.failures.push(error.message)
    }
  }

  for (const { algorithm, publicJwk, privateJwk, payload, jws, sub, jwt } of vectors) {
    const options = { algorithms: [algorithm] }
    const publicKey = await jose.importJWK(publicJwk, algorithm).catch(() => undefined)

    await record('AKP public key', async () =>
      publicKey !== undefined && publicJwk.kty === 'AKP' && publicJwk.alg === algorithm
        && publicJwk.priv === undefined && (await jose.calculateJwkThumbprint(publicJwk)) === publicJwk.kid)

    // jose imports the private key of jose-swift and what it signs verifies with the public key of jose-swift.
    await record('AKP private key', async () => {
      const privateKey = await jose.importJWK(privateJwk, algorithm)
      const signed = await new jose.CompactSign(new TextEncoder().encode('signed by jose'))
        .setProtectedHeader({ alg: algorithm }).sign(privateKey)
      await jose.compactVerify(signed, publicKey, options)
    })

    await record('JWS', async () => {
      const verified = await jose.compactVerify(jws, publicKey, options)
      return verified.protectedHeader.kid === publicJwk.kid
        && new TextDecoder().decode(verified.payload) === payload
    })

    await record('JWS with another payload is refused', async () => {
      const parts = jws.split('.')
      parts[1] = jose.base64url.encode('another payload')
      return jose.compactVerify(parts.join('.'), publicKey, options).then(() => false, () => true)
    })

    await record('JWT', async () => {
      const verified = await jose.jwtVerify(jwt, publicKey, {
        ...options, typ: 'JWT', issuer: JOSE_SWIFT, audience: NODE_JOSE, subject: sub,
        requiredClaims: ['iat', 'exp']
      })
      return verified.protectedHeader.kid === publicJwk.kid
    })
  }

  let allPassed = true
  for (const [name, { passed, failures }] of results) {
    const ok = passed === vectors.length
    allPassed &&= ok
    console.log(`jose verify ${name}: ${passed}/${vectors.length}  ${ok ? 'OK' : 'FAILED'}`)
    if (!ok) console.log(`  first failure: ${failures[0]}`)
  }
  return allPassed && vectors.length > 0
}
