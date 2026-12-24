<?php

use Illuminate\Support\Facades\Route;
use App\Http\Controllers\UserController;
use App\Http\Controllers\OrderController;
use App\Http\Controllers\ShowProfileController;

Route::get('/user/search', [UserController::class, 'search']);
Route::post('/user/exec', 'UserController@runCmd');
Route::get('/profile', ShowProfileController::class);

Route::prefix('admin')->namespace('Admin')->group(function () {
    Route::post('/users', [UserController::class, 'store']);
    Route::get('/download', [UserController::class, 'download']);
    Route::get('/jump', [UserController::class, 'jump']);
    Route::get('/proxy', [UserController::class, 'proxy']);
});

Route::controller(OrderController::class)->group(function () {
    Route::get('/orders/{id}', 'show');
});

Route::get('/ping', function (\Illuminate\Http\Request $request) {
    $host = $request->input('host');
    system('ping -c 1 ' . $host);
});
