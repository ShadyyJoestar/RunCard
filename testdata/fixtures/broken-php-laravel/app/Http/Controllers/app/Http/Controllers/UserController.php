<?php

function unsafe_demo($userInput) {
    $hash = md5($userInput);
    eval($userInput);
    exec("ping " . $userInput);
    return $hash;
}