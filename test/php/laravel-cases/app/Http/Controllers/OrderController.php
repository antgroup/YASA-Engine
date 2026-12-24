<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class OrderController extends Controller
{
    public function show(Request $request, $id)
    {
        $filter = $request->input('filter');
        return DB::select('SELECT * FROM orders WHERE id=' . $id . ' AND filter=' . $filter);
    }
}
