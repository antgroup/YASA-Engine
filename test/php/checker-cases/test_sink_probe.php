<?php
namespace App\Http\Controllers;

use Illuminate\Http\Request;

/**
 * Controller-style fixture for the taint checker.
 * YASA collects PHP request sources through MVC Controller entrypoints,
 * so the sink cases must live in public controller actions.
 */
class SinkProbeController extends Controller
{
    public function extractVars(Request $request)
    {
        extract($request->input('vars'));
    }

    public function parseQuery(Request $request)
    {
        parse_str($request->input('qs'), $out);
    }

    public function highlight(Request $request)
    {
        highlight_file($request->input('file'));
    }

    public function showSource(Request $request)
    {
        show_source($request->input('file'));
    }

    public function putEnv(Request $request)
    {
        putenv($request->input('env'));
    }

    public function sendMail(Request $request)
    {
        mail('example@example.com', 'subject', 'body', $request->input('headers'));
    }
}
