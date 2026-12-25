<?php

namespace App\Http\Controllers;

use App\Http\Requests\StoreUserRequest;
use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Redirect;
use Illuminate\Support\Facades\Storage;

class UserController extends Controller
{
    public function search(Request $request)
    {
        $name = $request->input('name');
        return DB::select("SELECT * FROM users WHERE name = '" . $name . "'");
    }

    public function runCmd(Request $request)
    {
        $cmd = $request->query('cmd');
        return shell_exec($cmd);
    }

    public function store(StoreUserRequest $request)
    {
        $data = $request->validated();
        $sort = $request->input('sort');
        return User::where('active', 1)
            ->whereRaw("name = '" . $data['name'] . "'")
            ->orderByRaw($sort)
            ->get();
    }

    public function download(Request $request)
    {
        $file = $request->input('file');
        return Storage::disk('local')->download($file);
    }

    public function jump(Request $request)
    {
        return Redirect::away($request->input('next'));
    }

    public function proxy(Request $request)
    {
        $url = $request->input('target');
        return Http::get($url);
    }

    public function rawSql()
    {
        $id = request()->input('id');
        return mysqli_query($conn, 'SELECT * FROM users WHERE id=' . $id);
    }

    public function magicProp(Request $request)
    {
        $raw = $request->rawField;
        return DB::statement('DELETE FROM logs WHERE tag = ' . $raw);
    }
}
