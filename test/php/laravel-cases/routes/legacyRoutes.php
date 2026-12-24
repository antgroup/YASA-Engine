<?php

use Illuminate\Routing\Router;

/** @var Router $router */
$router->group(['prefix' => '/legacy'], function (Router $router) {
    $router->get('raw', [
        'as' => 'legacy.raw',
        'uses' => 'UserController@rawSql',
    ]);
    $router->get('direct', [
        'as' => 'legacy.direct',
        'uses' => 'UserController@magicProp',
    ]);
});
