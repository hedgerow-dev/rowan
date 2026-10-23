const open = require("open");

module.exports = {
  redirectToAuthorization(authorizationUrl) {
    return open(authorizationUrl.toString()); // expect: tool_param
  },
};
