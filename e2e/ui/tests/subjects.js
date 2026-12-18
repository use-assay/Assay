// The recorded subjects (see internal/api/testdata/e2e/README.md). Each one is
// a state the UI must render distinctly.
const fs = require('fs');
const path = require('path');

const replay = path.resolve(__dirname, '..', '..', '..', 'internal', 'api', 'testdata', 'e2e', 'replay');

module.exports = {
  CLEAR: 'AQUA-GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA',
  HIGH: 'USDZ-GAKTLPC4ZV37SSCITQ5IS5AQ4WPF4CF4VZJQPPAROSGXMYOATF5U6XPR',
  CRITICAL: 'DOGE-GA22IDJNHUMC3XKUCCBFNTQIJOUBWINC5GCXHLJ2V6KZ3OWAXCULNQ7P',
  UNDETERMINED: 'USDC-GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN',
  NOT_FOUND: 'NOPE-GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA',
  FAILED: 'yUSDC-GDGTVWSM4MGS4T7Z6W4RPWOCHE2I6RDFCIFZGS3DOA63LWQTRNZNTTFF',
  // The synthetic exposure account: 11 credit trustlines, two pages.
  ACCOUNT: fs.readFileSync(path.join(replay, 'ACCOUNT'), 'utf8').trim(),
  HELD: 11,
};
