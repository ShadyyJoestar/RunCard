const { exec } = require("child_process");

function renderUser(el, userInput) {
  el.innerHTML = userInput;
  eval(userInput);
  exec("echo " + userInput);
}

const signing_key = "z9Q2mK7xP4vN8wR1tY6bC3fH5jL0sD";
module.exports = { renderUser, signing_key };