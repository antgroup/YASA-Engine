<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Blade;

class ShowProfileController extends Controller
{
    public function __invoke(Request $request)
    {
        $tpl = $request->input('tpl');
        return Blade::render($tpl);
    }
}
